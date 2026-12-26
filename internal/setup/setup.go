package setup

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/rawizhere/uncut-core/internal/config"
	"github.com/rawizhere/uncut-core/internal/db"
	"github.com/rawizhere/uncut-core/internal/nginx"
	"github.com/rawizhere/uncut-core/internal/singbox"
	"github.com/rawizhere/uncut-core/internal/tproxy"
	"github.com/rawizhere/uncut-core/internal/transport"
	"github.com/rawizhere/uncut-core/internal/updater"
)

type Options struct {
	DataDir            string
	InstallDir         string
	WebRoot            string
	SubsDir            string
	LogDir             string
	NginxConfDir       string
	NginxStreamConfDir string
	TProxyPublicDir    string
	RuleSetDir         string
	LogLevel           string
	// CheckSingBox and CheckNginx override the external config validation binaries in tests.
	CheckSingBox func(ctx context.Context, configPath string) error
	CheckNginx   func(ctx context.Context) error
}

func DefaultOptions(dataDir, installDir string) Options {
	return Options{
		DataDir:            dataDir,
		InstallDir:         installDir,
		WebRoot:            "/var/www/html",
		SubsDir:            "/var/www/cdn/subs",
		LogDir:             filepath.Join(dataDir, "logs", "nginx"),
		NginxConfDir:       nginx.DefaultConfDir,
		NginxStreamConfDir: nginx.StreamConfDir,
		TProxyPublicDir:    tproxy.DefaultPublicDir,
		RuleSetDir:         singbox.RuleSetDir,
		LogLevel:           cmp.Or(os.Getenv("SINGBOX_LOG_LEVEL"), "warn"),
	}
}

func (o Options) CertsDir() string {
	return filepath.Join(o.InstallDir, "certs", "certificates")
}

// Bootstrap prepares the node state once per daemon start: env seeds, keys, secrets, the public IP, protocol upgrades and the first clients. Every other command only Loads.
func Bootstrap(ctx context.Context, store *db.Store, cfg *config.AppConfig, opts Options) (config.Settings, error) {
	if _, err := setting(store, config.KeyDomain, cmp.Or(cfg.Domain, config.DefaultDomain)); err != nil {
		return config.Settings{}, fmt.Errorf("domain: %w", err)
	}

	if _, _, err := SyncServerIP(ctx, store, nil, false); err != nil {
		slog.Warn("Public IP detection failed", "error", err)
	}

	seed, err := ensureRealityKeys(store)
	if err != nil {
		return config.Settings{}, err
	}

	if err := EnsureAWGServerKeys(store); err != nil {
		return config.Settings{}, err
	}

	for key, n := range map[string]int{config.KeyRealityShortID: 8, config.KeyMTProtoRawSecret: 16, config.KeyWebProxySecret: 16} {
		value, err := get(store, key)
		if err != nil {
			return config.Settings{}, err
		}
		if value != "" {
			continue
		}
		if err := store.SetSetting(key, RandomHex(n)); err != nil {
			return config.Settings{}, fmt.Errorf("save setting %q: %w", key, err)
		}
	}

	defaultBW := cmp.Or(cfg.Bandwidth, config.DefaultHysteria2Bandwidth)
	for key, fallback := range map[string]string{
		config.KeyHysteria2HopPorts: config.Hysteria2HopPortsDefault,
		config.KeyHysteria2UpMbps:   defaultBW,
		config.KeyHysteria2DownMbps: defaultBW,
		config.KeyProtocols:         strings.Join(config.DefaultProtocolNames(), ","),
		config.KeyFingerprint:       config.DefaultFingerprint,
	} {
		if _, err := setting(store, key, fallback); err != nil {
			return config.Settings{}, err
		}
	}

	// Stored protocol lists are first-init snapshots, not choices: merge in new defaults or subscriptions omit them. Explicit lists stay alone.
	if err := mergeDefaultProtocols(store); err != nil {
		return config.Settings{}, err
	}

	optional := map[string]string{
		config.KeyEmail: cfg.Email,
		config.KeyTag:   cfg.Tag,
	}
	for key, value := range optional {
		if value == "" {
			continue
		}
		if err := store.SetSetting(key, value); err != nil {
			return config.Settings{}, fmt.Errorf("save setting %q: %w", key, err)
		}
	}

	if err := BackfillClientAWG(store); err != nil {
		return config.Settings{}, err
	}

	raw, err := get(store, config.KeyTransport)
	if err != nil {
		return config.Settings{}, err
	}
	if raw == "" {
		if err := SaveTransport(store, transport.Generate()); err != nil {
			return config.Settings{}, err
		}
	}
	if seed {
		clientNames := cfg.Clients
		if clientNames == "" {
			clientNames = "admin"
		}
		for _, name := range strings.Split(clientNames, ",") {
			name = strings.TrimSpace(name)
			if name == "" {
				continue
			}
			if _, err := AddClient(store, name, nil); err != nil && !errors.Is(err, ErrClientExists) {
				return config.Settings{}, fmt.Errorf("seed client %q: %w", name, err)
			}
		}
		if err := store.SetSetting(seedPending, ""); err != nil {
			return config.Settings{}, err
		}
	}

	return Load(store, opts)
}

func Load(store *db.Store, opts Options) (config.Settings, error) {
	values, err := store.Settings()
	if err != nil {
		return config.Settings{}, err
	}
	return config.ParseSettings(values, opts.LogLevel)
}

// SaveTransport stores the node's transport. Nil is refused: a missing transport would render obvious paths.
func SaveTransport(store *db.Store, t *transport.Transport) error {
	if t == nil {
		return fmt.Errorf("transport: nil")
	}
	if err := t.Validate(); err != nil {
		return fmt.Errorf("transport: %w", err)
	}
	data, err := json.Marshal(t)
	if err != nil {
		return fmt.Errorf("encode transport: %w", err)
	}
	return store.SetSetting(config.KeyTransport, string(data))
}

// CheckConfigs runs the consumers' own checks over the configs on disk.
func CheckConfigs(ctx context.Context, opts Options) error {
	if err := run(ctx, updater.SingBoxBin(opts.InstallDir), "check", "-c", filepath.Join(opts.InstallDir, "config.json")); err != nil {
		return err
	}
	return run(ctx, "nginx", "-t")
}

// run executes a config check and folds its output into the error, which is where the check says what is wrong.
func run(ctx context.Context, name string, args ...string) error {
	out, err := exec.CommandContext(ctx, name, args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s %s: %w: %s", name, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

func nginxRenderOptions(settings config.Settings, opts Options, hasCert bool) nginx.RenderOptions {
	return nginx.RenderOptions{
		Settings:      settings,
		InstallDir:    opts.InstallDir,
		SubsDir:       opts.SubsDir,
		LogDir:        opts.LogDir,
		WebRoot:       opts.WebRoot,
		ConfDir:       opts.NginxConfDir,
		StreamConfDir: opts.NginxStreamConfDir,
		HasCert:       hasCert,
	}
}

const seedPending = "seed_clients_pending"

func ensureRealityKeys(store *db.Store) (bool, error) {
	values, err := store.Settings()
	if err != nil {
		return false, err
	}
	priv, pub := values[config.KeyRealityPrivateKey], values[config.KeyRealityPublicKey]
	if priv != "" && pub != "" {
		return values[seedPending] == "1", nil
	}
	if priv != "" || pub != "" {
		return false, errors.New("incomplete Reality key pair")
	}
	privKey, pubKey, err := X25519KeyPair()
	if err != nil {
		return false, fmt.Errorf("generate reality key pair: %w", err)
	}

	privStr := base64.RawURLEncoding.EncodeToString(privKey)
	pubStr := base64.RawURLEncoding.EncodeToString(pubKey)

	if err := store.SetSettings(map[string]string{config.KeyRealityPrivateKey: privStr, config.KeyRealityPublicKey: pubStr, seedPending: "1"}); err != nil {
		return false, fmt.Errorf("save reality key pair: %w", err)
	}

	slog.Info("Generated Reality key pair")
	return true, nil
}

func setting(store *db.Store, key, fallback string) (string, error) {
	if val, err := store.GetSetting(key); !errors.Is(err, sql.ErrNoRows) {
		return val, err
	}
	if fallback == "" {
		return "", fmt.Errorf("setting %q is not configured", key)
	}
	if err := store.SetSetting(key, fallback); err != nil {
		return "", fmt.Errorf("save setting %q: %w", key, err)
	}
	return fallback, nil
}

func get(store *db.Store, key string) (string, error) {
	value, err := store.GetSetting(key)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return value, err
}

// mergeDefaultProtocols appends post-init default protocols to a non-explicit server list; an explicit one stays alone (merging resurrected disabled protocols).
func mergeDefaultProtocols(store *db.Store) error {
	defaults := config.DefaultProtocolNames()

	values, err := store.Settings()
	if err != nil {
		return err
	}
	if !config.ParseBool(values[config.KeyProtocolsExplicit]) {
		stored := config.SplitList(values[config.KeyProtocols])
		merged, added := mergeMissing(stored, defaults)
		if added > 0 {
			if err := store.SetSetting(config.KeyProtocols, strings.Join(merged, ",")); err != nil {
				return fmt.Errorf("merge protocols: %w", err)
			}
			slog.Info("Added protocols introduced by the upgrade", "added", added)
		}
	}

	return nil
}

func mergeMissing(base, want []string) ([]string, int) {
	seen := make(map[string]bool, len(base))
	for _, p := range base {
		seen[strings.TrimSpace(p)] = true
	}
	out := append([]string(nil), base...)
	added := 0
	for _, p := range want {
		if seen[p] {
			continue
		}
		seen[p] = true
		out = append(out, p)
		added++
	}
	return out, added
}
