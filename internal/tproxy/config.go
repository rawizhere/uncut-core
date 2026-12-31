package tproxy

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/rawizhere/uncut-core/internal/config"
)

type Profile struct {
	Name        string `json:"name"`
	Secret      string `json:"secret"`
	Backend     string `json:"backend"`
	CarrierMode string `json:"carrier_mode"`
}

type ProfilesConfig struct {
	Profiles []Profile `json:"profiles"`
}

// Limits pins upstream defaults; the bridge page reads the batch size back.
type Limits struct {
	MaxHeaderBytes            int `json:"max_header_bytes"`
	MaxBodyBytes              int `json:"max_body_bytes"`
	MaxFramePayload           int `json:"max_frame_payload"`
	CarrierBatchBytes         int `json:"carrier_batch_bytes"`
	MaxStreamsPerSession      int `json:"max_streams_per_session"`
	MaxClosedStreamIDs        int `json:"max_closed_stream_ids"`
	MaxPendingPerSession      int `json:"max_pending_per_session"`
	MaxPendingGlobal          int `json:"max_pending_global"`
	MaxPendingItemsPerSession int `json:"max_pending_items_per_session"`
	MaxPendingItemsGlobal     int `json:"max_pending_items_global"`
	MaxSessionsPerIP          int `json:"max_sessions_per_ip"`
	MaxSessionsGlobal         int `json:"max_sessions_global"`
	MaxStreamsGlobal          int `json:"max_streams_global"`
	MaxBackendDialsInFlight   int `json:"max_backend_dials_in_flight"`
	NewSessionsPerMinute      int `json:"new_sessions_per_minute"`
	NewSessionsBurst          int `json:"new_sessions_burst"`
	NewStreamsPerMinute       int `json:"new_streams_per_minute"`
	NewStreamsBurst           int `json:"new_streams_burst"`
	MaxBootstrapsPerIP        int `json:"max_bootstraps_per_ip"`
	MaxBootstrapsGlobal       int `json:"max_bootstraps_global"`
	NewBootstrapsPerMinute    int `json:"new_bootstraps_per_minute"`
	NewBootstrapsBurst        int `json:"new_bootstraps_burst"`
	MaxProfiles               int `json:"max_profiles"`
}

type Timeouts struct {
	BackendDial       string `json:"backend_dial"`
	LongPoll          string `json:"long_poll"`
	ReconnectGrace    string `json:"reconnect_grace"`
	BootstrapLifetime string `json:"bootstrap_lifetime"`
	ReadHeader        string `json:"read_header"`
	Idle              string `json:"idle"`
	Shutdown          string `json:"shutdown"`
}

type Config struct {
	PublicHostname string   `json:"public_hostname"`
	Listen         string   `json:"listen"`
	AdminListen    string   `json:"admin_listen"`
	PublicDir      string   `json:"public_dir"`
	ProfilesFile   string   `json:"profiles_file"`
	EnablePprof    bool     `json:"enable_pprof"`
	Limits         Limits   `json:"limits"`
	Timeouts       Timeouts `json:"timeouts"`
}

func defaultLimits() Limits {
	return Limits{
		MaxHeaderBytes:            16 * 1024,
		MaxBodyBytes:              2 * 1024 * 1024,
		MaxFramePayload:           1024 * 1024,
		CarrierBatchBytes:         2 * 1024 * 1024,
		MaxStreamsPerSession:      128,
		MaxClosedStreamIDs:        4096,
		MaxPendingPerSession:      16 * 1024 * 1024,
		MaxPendingGlobal:          100 * 1024 * 1024,
		MaxPendingItemsPerSession: 16 * 1024,
		MaxPendingItemsGlobal:     64 * 1024,
		MaxSessionsPerIP:          0,
		MaxSessionsGlobal:         64,
		MaxStreamsGlobal:          1024,
		MaxBackendDialsInFlight:   256,
		NewSessionsPerMinute:      600,
		NewSessionsBurst:          128,
		NewStreamsPerMinute:       6000,
		NewStreamsBurst:           512,
		MaxBootstrapsPerIP:        0,
		MaxBootstrapsGlobal:       512,
		NewBootstrapsPerMinute:    1200,
		NewBootstrapsBurst:        256,
		MaxProfiles:               32,
	}
}

func defaultTimeouts() Timeouts {
	return Timeouts{
		BackendDial:       "5s",
		LongPoll:          "25s",
		ReconnectGrace:    "2m",
		BootstrapLifetime: "2m",
		ReadHeader:        "10s",
		Idle:              "75s",
		Shutdown:          "15s",
	}
}

func ensureSiteIndex(publicDir string) error {
	if err := os.MkdirAll(publicDir, 0o755); err != nil {
		return fmt.Errorf("create public dir: %w", err)
	}

	indexPath := filepath.Join(publicDir, "index.html")
	if info, err := os.Lstat(indexPath); err == nil {
		if !info.Mode().IsRegular() {
			return errors.New("expected a regular site index")
		}
		return nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}

	indexHTML := `<!DOCTYPE html><html><head><meta name="robots" content="noindex"></head><body></body></html>`
	return config.WriteFileAtomic(indexPath, []byte(indexHTML), 0o644)
}

func validateTokenKey(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm() != 0600 {
		return errors.New("expected a regular token key with mode 0600")
	}
	if info.Size() != 32 {
		return fmt.Errorf("token key %s has %d bytes, want 32", path, info.Size())
	}
	return nil
}

// ensureTokenKey provisions a persistent 32-byte key file required by tproxy-server (>= d98eea77) for local carrier token signing.
func ensureTokenKey(path string) error {
	if err := validateTokenKey(path); err == nil {
		return nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return fmt.Errorf("generate token key: %w", err)
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".token-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(f.Name()) }()
	_, err = f.Write(key)
	if err = errors.Join(err, f.Close()); err != nil {
		return err
	}
	if err := os.Link(f.Name(), path); err != nil {
		if errors.Is(err, os.ErrExist) {
			return validateTokenKey(path)
		}
		return err
	}
	return nil
}

// DefaultPublicDir is where the operator-owned public site lives on a node.
const DefaultPublicDir = "/srv/tproxy-site"

// DefaultBackend is the loopback mtproto-proxy only tproxy itself may reach.
var DefaultBackend = net.JoinHostPort("127.0.0.1", strconv.Itoa(config.Ports.MTProtoBridge))

// EnsureRuntimeFiles creates the tproxy directory, public site index, and 32-byte token.key on disk.
func EnsureRuntimeFiles(installDir, publicDir string) error {
	tproxyDir := filepath.Join(installDir, "tproxy")
	if err := os.MkdirAll(tproxyDir, 0o700); err != nil {
		return fmt.Errorf("create tproxy dir: %w", err)
	}
	if publicDir == "" {
		publicDir = DefaultPublicDir
	}
	if err := ensureSiteIndex(publicDir); err != nil {
		return fmt.Errorf("ensure tproxy site index: %w", err)
	}
	if err := ensureTokenKey(filepath.Join(tproxyDir, "token.key")); err != nil {
		return fmt.Errorf("ensure tproxy token key: %w", err)
	}
	return nil
}

// Files renders the tproxy config and profiles by path with no filesystem side effects.
func Files(installDir, domain, secret, backend, publicDir string) (map[string][]byte, error) {
	tproxyDir := filepath.Join(installDir, "tproxy")
	if backend == "" {
		backend = DefaultBackend
	}
	if publicDir == "" {
		publicDir = DefaultPublicDir
	}

	profilesFile := filepath.Join(tproxyDir, "profiles.json")
	configFile := filepath.Join(tproxyDir, "config.json")

	profiles := ProfilesConfig{
		Profiles: []Profile{
			{
				Name:        "default",
				Secret:      secret,
				Backend:     backend,
				CarrierMode: "https",
			},
		},
	}

	cfg := Config{
		PublicHostname: domain,
		Listen:         net.JoinHostPort("127.0.0.1", config.DefaultTelegramProxyPort),
		AdminListen:    "127.0.0.1:8081",
		PublicDir:      publicDir,
		ProfilesFile:   profilesFile,
		EnablePprof:    false,
		Limits:         defaultLimits(),
		Timeouts:       defaultTimeouts(),
	}

	profilesData, err := json.MarshalIndent(profiles, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("marshal profiles: %w", err)
	}

	cfgData, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("marshal config: %w", err)
	}
	return map[string][]byte{profilesFile: profilesData, configFile: cfgData}, nil
}

// MaintainTelegramSecrets refreshes the middle-proxy secret and config now and daily;
// shouldRun skips network fetches when no local mtproto-proxy is active, and onChange runs only when a file changed.
func MaintainTelegramSecrets(ctx context.Context, shouldRun func() bool, onChange func()) {
	update := func() {
		if shouldRun != nil && !shouldRun() {
			return
		}
		changed, err := refreshPair(ctx, "/etc/mtproxy", "https://core.telegram.org/getProxySecret", "https://core.telegram.org/getProxyConfig")
		if err != nil {
			slog.Warn("Telegram proxy refresh failed", "error", err)
			return
		}
		if changed && onChange != nil {
			onChange()
		}
	}

	update()
	ticker := time.NewTicker(24 * time.Hour)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			update()
		}
	}
}

func refreshPair(ctx context.Context, dir, secretURL, configURL string) (bool, error) {
	stage, err := os.MkdirTemp(dir, ".refresh-")
	if err != nil {
		return false, err
	}
	defer func() { _ = os.RemoveAll(stage) }()
	secret, conf := filepath.Join(dir, "proxy-secret"), filepath.Join(dir, "proxy-multi.conf")
	s, c := filepath.Join(stage, "secret"), filepath.Join(stage, "config")
	if err = refreshFile(ctx, secretURL, s, true); err != nil {
		return false, err
	}
	if err = refreshFile(ctx, configURL, c, false); err != nil {
		return false, err
	}
	oldSecret, err := os.ReadFile(secret)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return false, err
	}
	oldConfig, err := os.ReadFile(conf)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return false, err
	}
	newSecret, err := os.ReadFile(s)
	if err != nil {
		return false, err
	}
	newConfig, err := os.ReadFile(c)
	if err != nil {
		return false, err
	}
	if bytes.Equal(oldSecret, newSecret) && bytes.Equal(oldConfig, newConfig) {
		return false, nil
	}
	backup := filepath.Join(stage, "old")
	hasBackup := false
	if err = os.Link(secret, backup); err == nil {
		hasBackup = true
	} else if !errors.Is(err, os.ErrNotExist) {
		return false, err
	}
	if err = os.Rename(s, secret); err != nil {
		return false, err
	}
	if err = os.Rename(c, conf); err != nil {
		if hasBackup {
			return false, errors.Join(err, os.Rename(backup, secret))
		}
		return false, errors.Join(err, os.Remove(secret))
	}
	return true, nil
}

func validTelegramFile(data []byte, secret bool) bool {
	if secret {
		return len(data) >= 32 && len(data)%16 == 0 && len(data) <= 4096 && bytes.IndexFunc(data, func(r rune) bool { return r < 32 || r > 126 }) >= 0 && !bytes.Equal(data, bytes.Repeat(data[:1], len(data)))
	}
	found := false
	for line := range strings.Lines(string(data)) {
		fields := strings.Fields(line)
		if len(fields) == 0 || fields[0] != "proxy_for" {
			continue
		}
		if len(fields) != 3 || !strings.HasSuffix(fields[2], ";") {
			return false
		}
		if _, err := strconv.Atoi(fields[1]); err != nil {
			return false
		}
		if _, err := netip.ParseAddrPort(strings.TrimSuffix(fields[2], ";")); err != nil {
			return false
		}
		found = true
	}
	return found
}

func refreshFile(ctx context.Context, url, path string, secret bool) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	resp, err := (&http.Client{Timeout: 15 * time.Second}).Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("status %d", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, (1<<20)+1))
	if err != nil {
		return err
	}
	if len(data) > 1<<20 || !validTelegramFile(data, secret) {
		return errors.New("invalid Telegram proxy file")
	}
	return config.WriteFileAtomic(path, data, 0640)
}
