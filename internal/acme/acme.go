package acme

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/go-acme/lego/v4/certcrypto"
	"github.com/go-acme/lego/v4/certificate"
	"github.com/go-acme/lego/v4/lego"
	"github.com/go-acme/lego/v4/providers/http/webroot"
	"github.com/go-acme/lego/v4/registration"
	"github.com/rawizhere/uncut-core/internal/config"
)

// checkInterval is cheap (a local file parse while valid) and short enough to pick up a change-domain whose own issuance failed.
const checkInterval = time.Hour

var errNoCertificate = errors.New("no certificate")

// Manager issues TLS certificates from Let's Encrypt (the only supported CA) over HTTP-01 via webroot. The ssl server renders only after the first certificate lands.
type Manager struct {
	domain   string
	email    string
	certsDir string
	webRoot  string
}

func New(domain, email, certsDir, webRoot string) *Manager {
	return &Manager{
		domain:   domain,
		email:    email,
		certsDir: certsDir,
		webRoot:  webRoot,
	}
}

func (m *Manager) CertPath() string {
	return filepath.Join(m.certsDir, m.domain+".crt")
}

func (m *Manager) KeyPath() string {
	return filepath.Join(m.certsDir, m.domain+".key")
}

func (m *Manager) Ensure() (bool, error) {
	if m.valid() {
		return false, nil
	}

	if err := m.issue(); err != nil {
		return false, err
	}
	return true, nil
}

func (m *Manager) ForceRenew() error {
	return m.issue()
}

func Maintain(ctx context.Context, current func() (*Manager, error), onRenew func()) {
	MaintainWithRetry(ctx, current, func() error {
		if onRenew != nil {
			onRenew()
		}
		return nil
	})
}

// MaintainWithRetry retries activation without placing another certificate order.
func MaintainWithRetry(ctx context.Context, current func() (*Manager, error), onRenew func() error) {
	pending := false
	backoff := 5 * time.Second
	for {
		wait := checkInterval
		m, err := current()
		if err == nil {
			if !pending {
				pending, err = m.Ensure()
			}
			if err == nil && pending && onRenew != nil {
				err = onRenew()
				pending = err != nil
			}
		}
		if err != nil {
			slog.Warn("Certificate maintenance failed, retrying", "backoff", backoff, "error", err)
			wait = backoff
			backoff = min(backoff*2, 10*time.Minute)
		} else {
			backoff = 5 * time.Second
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
	}
}

func (m *Manager) valid() bool {
	cert, err := m.Inspect()
	if err != nil {
		return false
	}
	// Renew in the last third of the lifetime: 30 days of a 90-day cert, and still right as Let's Encrypt shortens lifetimes.
	return time.Until(cert.NotAfter) > cert.NotAfter.Sub(cert.NotBefore)/3
}

// Expires reports the certificate's expiry; the renewal window uses it.
func (m *Manager) Expires() (time.Time, error) {
	cert, err := m.Certificate()
	if err != nil {
		return time.Time{}, err
	}
	return cert.NotAfter, nil
}

// Certificate parses the installed leaf certificate.
func (m *Manager) Certificate() (*x509.Certificate, error) {
	data, err := os.ReadFile(m.CertPath())
	if err != nil {
		return nil, err
	}

	block, _ := pem.Decode(data)
	if block == nil {
		return nil, errNoCertificate
	}
	return x509.ParseCertificate(block.Bytes)
}

func validatePair(domain string, cert, key []byte) (*x509.Certificate, error) {
	pair, err := tls.X509KeyPair(cert, key)
	if err != nil {
		return nil, err
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return nil, err
	}
	if err = leaf.VerifyHostname(domain); err != nil {
		return nil, err
	}
	now := time.Now()
	if now.Before(leaf.NotBefore) || !now.Before(leaf.NotAfter) {
		return nil, errors.New("certificate outside validity period")
	}
	return leaf, nil
}

func (m *Manager) Inspect() (*x509.Certificate, error) {
	cert, err := os.ReadFile(m.CertPath())
	if err != nil {
		return nil, err
	}
	key, err := os.ReadFile(m.KeyPath())
	if err != nil {
		return nil, err
	}
	return validatePair(m.domain, cert, key)
}

func (m *Manager) lock() (*os.File, error) {
	if err := os.MkdirAll(m.certsDir, 0755); err != nil {
		return nil, err
	}
	dir, err := os.Open(m.certsDir)
	if err != nil {
		return nil, err
	}
	if err = syscall.Flock(int(dir.Fd()), syscall.LOCK_EX); err != nil {
		_ = dir.Close()
		return nil, err
	}
	return dir, nil
}

// Install switches both stable paths through one generation symlink.
func (m *Manager) Install(cert, key []byte) error {
	if !filepath.IsLocal(m.domain) || filepath.Base(m.domain) != m.domain || m.domain == "." {
		return errors.New("invalid certificate domain")
	}
	if _, err := validatePair(m.domain, cert, key); err != nil {
		return err
	}
	lock, err := m.lock()
	if err != nil {
		return err
	}
	defer func() { _ = lock.Close() }()
	root := filepath.Join(m.certsDir, "."+m.domain)
	if err = os.MkdirAll(root, 0700); err != nil {
		return err
	}
	dir, err := os.MkdirTemp(root, "pair-")
	if err != nil {
		return err
	}
	published := false
	defer func() {
		if !published {
			_ = os.RemoveAll(dir)
		}
	}()
	for name, data := range map[string][]byte{"cert": cert, "key": key} {
		mode := os.FileMode(0600)
		if name == "cert" {
			mode = 0644
		}
		if err = config.WriteFileAtomic(filepath.Join(dir, name), data, mode); err != nil {
			return err
		}
	}
	current := filepath.Join(root, "current")
	old, _ := os.Readlink(current)
	_, certStatErr := os.Lstat(m.CertPath())
	_, keyStatErr := os.Lstat(m.KeyPath())
	fresh := old == "" && errors.Is(certStatErr, os.ErrNotExist) && errors.Is(keyStatErr, os.ErrNotExist)
	if fresh {
		next := filepath.Join(dir, "next")
		if err = os.Symlink(filepath.Base(dir), next); err != nil {
			return err
		}
		if err = os.Rename(next, current); err != nil {
			return err
		}
		published = true
	}
	for path, name := range map[string]string{m.CertPath(): "cert", m.KeyPath(): "key"} {
		target := filepath.Join(filepath.Base(root), "current", name)
		if link, _ := os.Readlink(path); link == target {
			continue
		}
		if _, err = os.Lstat(path); err == nil {
			if _, err = os.Stat(current); errors.Is(err, os.ErrNotExist) {
				legacy, err := os.MkdirTemp(root, "pair-")
				if err != nil {
					return err
				}
				for previous, label := range map[string]string{m.CertPath(): "cert", m.KeyPath(): "key"} {
					if err = os.Link(previous, filepath.Join(legacy, label)); err != nil && !errors.Is(err, os.ErrNotExist) {
						return err
					}
				}
				old = filepath.Base(legacy)
				if err = os.Symlink(old, current); err != nil {
					return err
				}
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		tmp := filepath.Join(dir, "link")
		if err = os.Symlink(target, tmp); err != nil {
			return err
		}
		if err = os.Rename(tmp, path); err != nil {
			return err
		}
	}
	if !fresh {
		next := filepath.Join(dir, "next")
		if err = os.Symlink(filepath.Base(dir), next); err != nil {
			return err
		}
		if err = os.Rename(next, current); err != nil {
			return err
		}
		published = true
	}
	if strings.HasPrefix(old, "pair-") && filepath.Base(old) == old {
		_ = os.RemoveAll(filepath.Join(root, old))
	}
	return nil
}

func (m *Manager) getAccountKey() (crypto.PrivateKey, error) {
	lock, err := m.lock()
	if err != nil {
		return nil, err
	}
	defer func() { _ = lock.Close() }()
	path := filepath.Join(m.certsDir, "acme_account.key")
	data, err := os.ReadFile(path)
	if err == nil {
		block, _ := pem.Decode(data)
		if block == nil {
			return nil, errors.New("invalid ACME account key")
		}
		return x509.ParseECPrivateKey(block.Bytes)
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, err
	}
	if err = config.WriteFileAtomic(path, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}), 0600); err != nil {
		return nil, err
	}
	return key, nil
}

func (m *Manager) issue() error {
	accountKey, err := m.getAccountKey()
	if err != nil {
		return err
	}

	email := m.email
	if email == "" {
		email = "admin@" + m.domain
	}
	account := &user{email: email, key: accountKey}
	cfg := lego.NewConfig(account)
	cfg.Certificate.KeyType = certcrypto.EC256
	cfg.CADirURL = lego.LEDirectoryProduction

	client, err := lego.NewClient(cfg)
	if err != nil {
		return fmt.Errorf("create lego client: %w", err)
	}

	provider, err := webroot.NewHTTPProvider(m.webRoot)
	if err != nil {
		return fmt.Errorf("create webroot provider: %w", err)
	}
	if err := client.Challenge.SetHTTP01Provider(provider); err != nil {
		return fmt.Errorf("set http-01 provider: %w", err)
	}

	reg, err := client.Registration.ResolveAccountByKey()
	if err != nil {
		reg, err = client.Registration.Register(registration.RegisterOptions{TermsOfServiceAgreed: true})
	}
	if err != nil {
		return fmt.Errorf("acme registration: %w", err)
	}
	account.reg = reg

	res, err := client.Certificate.Obtain(certificate.ObtainRequest{
		Domains: []string{m.domain},
		Bundle:  true,
	})
	if err != nil {
		return fmt.Errorf("certificate obtain: %w", err)
	}

	if err := m.Install(res.Certificate, res.PrivateKey); err != nil {
		return err
	}
	slog.Info("Issued TLS certificate", "domain", m.domain, "ca", "letsencrypt")
	return nil
}

type user struct {
	email string
	key   crypto.PrivateKey
	reg   *registration.Resource
}

func (u *user) GetEmail() string {
	return u.email
}

func (u *user) GetRegistration() *registration.Resource {
	return u.reg
}

func (u *user) GetPrivateKey() crypto.PrivateKey {
	return u.key
}
