package setup

import (
	"cmp"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/rawizhere/uncut-core/internal/config"
	"github.com/rawizhere/uncut-core/internal/core"
	"github.com/rawizhere/uncut-core/internal/db"
	"github.com/rawizhere/uncut-core/internal/nginx"
	"github.com/rawizhere/uncut-core/internal/transport"
	"github.com/rawizhere/uncut-core/internal/updater"
)

type Options struct {
	DataDir    string
	InstallDir string
	WebRoot    string
	SubsDir    string
	LogDir     string
}

func DefaultOptions(dataDir, installDir string) Options {
	return Options{
		DataDir:    dataDir,
		InstallDir: installDir,
		WebRoot:    "/var/www/html",
		SubsDir:    "/var/www/cdn/subs",
		LogDir:     filepath.Join(dataDir, "logs", "nginx"),
	}
}

func (o Options) CertsDir() string {
	return filepath.Join(o.InstallDir, "certs", "certificates")
}

// Bootstrap prepares the node state once per daemon start: env seeds, keys, secrets, the public IP, protocol upgrades and the first clients. Every other command only Loads.
func Bootstrap(ctx context.Context, store *db.Store, cfg *config.AppConfig, opts Options) (config.Settings, error) {
	// DOMAIN seeds a fresh node only: after that the domain belongs to raw change-domain, and the env would silently revert it.
	if _, err := setting(store, "domain", cmp.Or(cfg.Domain, config.DefaultDomain)); err != nil {
		return config.Settings{}, fmt.Errorf("domain: %w", err)
	}

	if _, _, err := core.SyncServerIP(ctx, store, nil, false); err != nil {
		slog.Warn("Public IP detection failed", "error", err)
	}

	fresh, err := ensureRealityKeys(store)
	if err != nil {
		return config.Settings{}, err
	}

	if err := core.EnsureAWGServerKeys(store); err != nil {
		return config.Settings{}, err
	}

	// Node secrets: hex of n random bytes, generated once. hysteria2_obfs is opt-in: unset keeps the h3 masquerade posture on UDP 443.
	for key, n := range map[string]int{"reality_short_id": 8, "mtproto_raw_secret": 16, "webproxy_secret": 16} {
		if get(store, key) != "" {
			continue
		}
		if err := store.SetSetting(key, core.RandomHex(n)); err != nil {
			return config.Settings{}, fmt.Errorf("save setting %q: %w", key, err)
		}
	}

	defaultBW := cmp.Or(cfg.Bandwidth, config.DefaultHysteria2Bandwidth)
	for key, fallback := range map[string]string{
		"hysteria2_hop_ports": config.Hysteria2HopPortsDefault,
		"hysteria2_up_mbps":   defaultBW,
		"hysteria2_down_mbps": defaultBW,
		"protocols":           strings.Join(config.DefaultProtocolNames(), ","),
		"fingerprint":         config.DefaultFingerprint,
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
		"email": cfg.Email,
		"tag":   cfg.Tag,
	}
	for key, value := range optional {
		if value == "" {
			continue
		}
		if err := store.SetSetting(key, value); err != nil {
			return config.Settings{}, fmt.Errorf("save setting %q: %w", key, err)
		}
	}

	// AmneziaWG peer material for clients created before the protocol existed.
	if err := core.BackfillClientAWG(store); err != nil {
		return config.Settings{}, err
	}

	// Seed clients on the first init only: a node whose operator deleted every client must not grow admin back on restart.
	if fresh {
		clientNames := cfg.Clients
		if clientNames == "" {
			clientNames = "admin"
		}
		for _, name := range strings.Split(clientNames, ",") {
			name = strings.TrimSpace(name)
			if name == "" {
				continue
			}
			if _, err := core.AddClient(store, name, nil); err != nil {
				slog.Warn("Failed to seed initial client", "name", name, "error", err)
			}
		}
	}

	return Load(store, opts)
}

func Load(store *db.Store, opts Options) (config.Settings, error) {
	values, err := store.Settings()
	if err != nil {
		return config.Settings{}, err
	}
	if values["transport"] == "" {
		t := transport.Generate()
		if err := SaveTransport(store, t); err != nil {
			return config.Settings{}, err
		}
		values, err = store.Settings()
		if err != nil {
			return config.Settings{}, err
		}
	}
	return parseSettings(values, opts)
}

func parseSettings(values map[string]string, opts Options) (config.Settings, error) {
	settings := config.Settings{
		InstallDir:           opts.InstallDir,
		SubsDir:              opts.SubsDir,
		LogDir:               opts.LogDir,
		Protocols:            splitList(values["protocols"]),
		Domain:               values["domain"],
		IP:                   values["server_ip"],
		Tag:                  values["tag"],
		Email:                values["email"],
		RealityPrivKey:       values["reality_private_key"],
		RealityPubKey:        values["reality_public_key"],
		RealityShortID:       values["reality_short_id"],
		Hysteria2Obfs:        values["hysteria2_obfs"],
		Hysteria2HopPorts:    values["hysteria2_hop_ports"],
		Hysteria2UpMbps:      values["hysteria2_up_mbps"],
		Hysteria2DownMbps:    values["hysteria2_down_mbps"],
		Fingerprint:          cmp.Or(values["fingerprint"], config.DefaultFingerprint),
		MTProtoRawSecret:     values["mtproto_raw_secret"],
		WebProxySecret:       values["webproxy_secret"],
		WebProxyDisabled:     values["webproxy_disabled"] == "1",
		DoHDisabled:          values["doh_disabled"] == "1",
		DNSUpstreams:         splitList(values["dns_upstreams"]),
		AWGDNS:               splitList(values["awg_dns"]),
		WebProxyExtraSecrets: splitList(values["webproxy_extra_secrets"]),
		TelegramRoute:        values["telegram_route"] == "1",
		Upstream:             values["upstream"],
		Egress:               values["egress"],
		MTProtoTLSDomain:     values["mtproto_tls_domain"],
		AmneziaWGPrivKey:     values["awg_private_key"],
		AmneziaWGPubKey:      values["awg_public_key"],
		AmneziaWGHeaderKey:   values["awg_header_protection_key"],
		LogLevel:             cmp.Or(os.Getenv("SINGBOX_LOG_LEVEL"), "warn"),
	}
	if raw := values["awg_obfs"]; raw != "" {
		var obfs config.AWGObfs
		if err := json.Unmarshal([]byte(raw), &obfs); err == nil {
			settings.AmneziaWGObfs = &obfs
		}
	}
	if p, err := strconv.Atoi(values["awg_port"]); err == nil {
		settings.AWGPort = p
	}
	if p, err := strconv.Atoi(values["tls_port"]); err == nil {
		settings.TLSPort = p
	}

	if err := json.Unmarshal([]byte(values["transport"]), &settings.Transport); err != nil {
		return config.Settings{}, fmt.Errorf("parse transport: %w", err)
	}
	if settings.Transport == nil {
		return config.Settings{}, fmt.Errorf("missing transport")
	}
	settings.RealityServerName = cmp.Or(settings.Transport.RealitySNI(), settings.Domain)
	if settings.Domain == "" {
		return config.Settings{}, fmt.Errorf("domain is not configured")
	}
	return settings, nil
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
	return store.SetSetting("transport", string(data))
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

// DaemonAddr is the daemon's loopback control and probe listener.
const DaemonAddr = "127.0.0.1:8088"

// Reload asks the daemon to re-render and reload, restarting the named children after: the daemon is the only writer of configs and the only holder of the children.
func Reload(ctx context.Context, restart ...string) error {
	return requestReload(ctx, false, restart)
}

func ForceReload(ctx context.Context) error { return requestReload(ctx, true, nil) }

func requestReload(ctx context.Context, force bool, restart []string) error {
	q := url.Values{}
	if force {
		q.Set("force", "1")
	}
	if len(restart) > 0 {
		q.Set("restart", strings.Join(restart, ","))
	}
	u := "http://" + DaemonAddr + "/reload"
	if enc := q.Encode(); enc != "" {
		u += "?" + enc
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, nil)
	if err != nil {
		return err
	}
	resp, err := (&http.Client{Timeout: 90 * time.Second}).Do(req)
	if err != nil {
		return fmt.Errorf("daemon not reachable, the change is saved and applies on its next start: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusNoContent {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("daemon reload: %s", strings.TrimSpace(string(body)))
	}
	return nil
}

func generatorOptions(settings config.Settings, opts Options) nginx.GeneratorOptions {
	return nginx.GeneratorOptions{
		Domain:            settings.Domain,
		InstallDir:        opts.InstallDir,
		SubsDir:           settings.SubsDir,
		LogDir:            settings.LogDir,
		WebRoot:           opts.WebRoot,
		ActiveProtocols:   settings.Protocols,
		Transport:         settings.Transport,
		RealityServerName: settings.RealityServerName,
		MTProtoTLSDomain:  settings.MTProtoTLSDomain,
		WebProxyEnabled:   settings.WebProxyEnabled(),
		DoHEnabled:        settings.DoHEnabled(),
	}
}

// ensureRealityKeys generates the reality pair once; true means it just did, which marks the node's first init.
func ensureRealityKeys(store *db.Store) (bool, error) {
	if get(store, "reality_private_key") != "" && get(store, "reality_public_key") != "" {
		return false, nil
	}

	privKey, pubKey, err := core.X25519KeyPair()
	if err != nil {
		return false, fmt.Errorf("generate reality key pair: %w", err)
	}

	privStr := base64.RawURLEncoding.EncodeToString(privKey)
	pubStr := base64.RawURLEncoding.EncodeToString(pubKey)

	if err := store.SetSettings(map[string]string{"reality_private_key": privStr, "reality_public_key": pubStr}); err != nil {
		return false, fmt.Errorf("save reality key pair: %w", err)
	}

	slog.Info("Generated Reality key pair")
	return true, nil
}

func setting(store *db.Store, key, fallback string) (string, error) {
	if val, err := store.GetSetting(key); err == nil {
		return val, nil
	}
	if fallback == "" {
		return "", fmt.Errorf("setting %q is not configured", key)
	}
	if err := store.SetSetting(key, fallback); err != nil {
		return "", fmt.Errorf("save setting %q: %w", key, err)
	}
	return fallback, nil
}

func get(store *db.Store, key string) string {
	value, err := store.GetSetting(key)
	if err != nil {
		return ""
	}
	return value
}

// mergeDefaultProtocols appends post-init default protocols to a non-explicit server list; an explicit one stays alone (merging resurrected disabled protocols).
func mergeDefaultProtocols(store *db.Store) error {
	defaults := config.DefaultProtocolNames()

	if get(store, "protocols_explicit") != "true" {
		stored := splitList(get(store, "protocols"))
		merged, added := mergeMissing(stored, defaults)
		if added > 0 {
			if err := store.SetSetting("protocols", strings.Join(merged, ",")); err != nil {
				return fmt.Errorf("merge protocols: %w", err)
			}
			slog.Info("Added protocols introduced by the upgrade", "added", added)
		}
	}

	// Client snapshots need no merge: EffectiveProtocols already adds the server set to every non-explicit client.
	return nil
}

// mergeMissing appends the missing entries in want order; returns the count.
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

func splitList(value string) []string {
	if strings.TrimSpace(value) == "" {
		return nil
	}
	parts := strings.Split(value, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}
