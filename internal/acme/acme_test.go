package acme

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func testPair(t *testing.T, host string, from time.Time) ([]byte, []byte) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leaf := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{host}, NotBefore: from, NotAfter: from.Add(24 * time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, leaf, leaf, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	key, err := x509.MarshalECPrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: key})
}

func TestInstall(t *testing.T) {
	m := New("node.example.com", "", t.TempDir(), "")
	cert, key := testPair(t, m.domain, time.Now().Add(-time.Hour))
	if err := os.WriteFile(m.CertPath(), cert, 0644); err != nil {
		t.Fatal(err)
	}
	if m.valid() {
		t.Fatal("accepted missing key")
	}
	next, other := testPair(t, m.domain, time.Now().Add(-time.Hour))
	if err := os.WriteFile(m.KeyPath(), other, 0600); err != nil {
		t.Fatal(err)
	}
	if m.valid() {
		t.Fatal("accepted mismatched key")
	}
	if err := m.Install(cert, key); err != nil || !m.valid() {
		t.Fatal("install", err)
	}
	if err := m.Install(cert, other); err == nil || !m.valid() {
		t.Fatal("bad replacement damaged valid pair")
	}
	if err := m.Install(next, other); err != nil || !m.valid() {
		t.Fatal("replace", err)
	}
	for _, from := range []time.Time{time.Now().Add(time.Hour), time.Now().Add(-48 * time.Hour)} {
		c, k := testPair(t, m.domain, from)
		if err := m.Install(c, k); err == nil {
			t.Fatal("invalid validity period accepted")
		}
	}
}

func TestAccountKey(t *testing.T) {
	m := New("node.example.com", "", t.TempDir(), "")
	if _, err := m.getAccountKey(); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(m.certsDir, "acme_account.key")
	if err := os.WriteFile(path, []byte("broken"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := m.getAccountKey(); err == nil {
		t.Fatal("corrupt key overwritten")
	}
	m.certsDir = path
	if _, err := m.getAccountKey(); err == nil {
		t.Fatal("directory error ignored")
	}
}
