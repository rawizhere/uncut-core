// Package nodeops holds the node commands' business logic as plain functions over (store, options); cmd/uncut keeps only flag parsing and output.
package nodeops

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/rawizhere/uncut-core/internal/acme"
	"github.com/rawizhere/uncut-core/internal/config"
	"github.com/rawizhere/uncut-core/internal/core"
	"github.com/rawizhere/uncut-core/internal/db"
	"github.com/rawizhere/uncut-core/internal/links"
	"github.com/rawizhere/uncut-core/internal/qrcode"
	"github.com/rawizhere/uncut-core/internal/setup"
	"github.com/rawizhere/uncut-core/internal/singbox"
	"github.com/rawizhere/uncut-core/internal/transport"
	"github.com/rawizhere/uncut-core/internal/updater"
)

// ClientView is the machine-readable client record `raw add --json` and `raw list --json` print.
type ClientView struct {
	Name         string `json:"name"`
	UUID         string `json:"uuid"`
	SubHash      string `json:"sub_hash"`
	Subscription string `json:"subscription"`
	// Protocols mirrors the stored allowlist; explicit false means inherit.
	Protocols         []string `json:"protocols,omitempty"`
	ProtocolsExplicit bool     `json:"protocols_explicit,omitempty"`
	Disabled          bool     `json:"disabled,omitempty"`
	Egress            string   `json:"egress,omitempty"`
}

// NewClientView renders one client; the subscription URL comes from the transport.
func NewClientView(c config.Client, domain string, l *transport.Transport) ClientView {
	return ClientView{
		Name:              c.Name,
		UUID:              c.UUID,
		SubHash:           c.SubHash,
		Subscription:      l.SubURL(domain, c.SubHash),
		Protocols:         c.Protocols,
		ProtocolsExplicit: c.ProtocolsExplicit,
		Disabled:          c.Disabled,
		Egress:            c.Egress,
	}
}

// ClientList is the payload of `raw list --json`.
type ClientList struct {
	Clients          []ClientView `json:"clients"`
	Domain           string       `json:"domain"`
	MTProtoRawSecret string       `json:"mtproto_raw_secret"`
}

// Info is the payload of `raw info --json`.
type Info struct {
	Version string `json:"version"`
	Tag     string `json:"tag"`
	Domain  string `json:"domain"`
	TLSPort int    `json:"tls_port"`
	// TransportRev fingerprints the paths; change it and every link re-issues.
	TransportRev string   `json:"transport_rev"`
	Protocols    []string `json:"protocols"`
	Clients      int      `json:"clients"`
	CertExpires  string   `json:"cert_expires"`
	// Egress reports how client traffic leaves: direct, warp, or upstream.
	Egress string `json:"egress"`
	// Upstream lists cascade exits as scheme://host:port without passwords.
	Upstream string `json:"upstream"`
	// WebProxyEnabled reports whether tproxy-server is active.
	WebProxyEnabled bool `json:"webproxy_enabled"`
	// WebProxyCascaded reports whether tproxy-server forwards MTProto streams through sing-box upstream.
	WebProxyCascaded bool `json:"webproxy_cascaded,omitempty"`
	// WebProxyExtraSecrets lists extra MTProto secrets accepted by local mtproto-proxy from cascade entry nodes.
	WebProxyExtraSecrets []string `json:"webproxy_extra_secrets,omitempty"`
	// TelegramRoute reports whether cascade-aware Telegram routing (upstream on entry, direct bypass of WARP on exit) is enabled.
	TelegramRoute bool `json:"telegram_route,omitempty"`
	// BridgeURL is the masked Telegram web-proxy page; empty when disabled or without a secret.
	BridgeURL string `json:"bridge_url"`
	// WebProxyURL is the tg://webproxy link carrying the marked secret.
	WebProxyURL string `json:"webproxy_url"`
	// MTProtoTLSDomain is the FakeTLS impersonation target; empty = branch off.
	MTProtoTLSDomain string `json:"mtproto_tls_domain"`
	// MTProtoURL is the t.me FakeTLS proxy link; empty while the branch is off.
	MTProtoURL string `json:"mtproto_url"`
	// SingBoxVersion is the sing-box artifact the daemon actually runs: a Maintenance-installed volume copy wins over the image pin.
	SingBoxVersion string `json:"singbox_version"`
	// SingBoxImageVersion is the sing-box shipped with the container image; set when a volume copy shadows it.
	SingBoxImageVersion string `json:"singbox_image_version,omitempty"`
	// DoHEnabled reports whether CoreDNS and the private DoH endpoint are active.
	DoHEnabled bool `json:"doh_enabled"`
	// DohURL is the private DoH endpoint behind nginx; empty when DoH is disabled.
	DohURL string `json:"doh_url"`
}

// AddClient creates the client and rebuilds.
func AddClient(ctx context.Context, store *db.Store, opts setup.Options, name string, protos []string) (*ClientView, error) {
	if name == "" {
		return nil, errors.New("client name is required")
	}

	settings, err := setup.Load(store, opts)
	if err != nil {
		return nil, err
	}

	// An operator-passed --protocols is an explicit allowlist; none is a default snapshot.
	client, err := core.AddClient(store, name, protos)
	if err != nil {
		return nil, err
	}

	if err := setup.Reload(ctx); err != nil {
		return nil, fmt.Errorf("rebuild configs: %w", err)
	}

	view := NewClientView(*client, settings.HTTPSHost(), settings.Transport)
	return &view, nil
}

// RotateSub replaces the client's subscription token and rebuilds; the old subscription URL dies.
func RotateSub(ctx context.Context, store *db.Store, opts setup.Options, name string) (*ClientView, error) {
	client, err := findClient(store, name)
	if err != nil {
		return nil, err
	}

	settings, err := setup.Load(store, opts)
	if err != nil {
		return nil, err
	}

	client, err = core.RotateClientSub(store, client.UUID)
	if err != nil {
		return nil, err
	}

	if err := setup.Reload(ctx); err != nil {
		return nil, fmt.Errorf("rebuild configs: %w", err)
	}

	view := NewClientView(*client, settings.HTTPSHost(), settings.Transport)
	return &view, nil
}

// findClient resolves a client by exact name or UUID.
func findClient(store *db.Store, name string) (*config.Client, error) {
	clients, err := store.GetClients()
	if err != nil {
		return nil, err
	}
	for i := range clients {
		if clients[i].Name == name || clients[i].UUID == name {
			return &clients[i], nil
		}
	}
	return nil, fmt.Errorf("client not found: %s", name)
}

// ClientQR renders the client's subscription URL and an ASCII QR code so operators can hand off subscriptions without sending links through messengers.
func ClientQR(store *db.Store, opts setup.Options, name string) (subURL, qr string, err error) {
	client, err := findClient(store, name)
	if err != nil {
		return "", "", err
	}
	settings, err := setup.Load(store, opts)
	if err != nil {
		return "", "", err
	}
	subURL = settings.Transport.SubURL(settings.HTTPSHost(), client.SubHash)
	qr, err = qrcode.GenerateASCII(subURL)
	if err != nil {
		return "", "", fmt.Errorf("render qr: %w", err)
	}
	return subURL, qr, nil
}

// ClientAWGConf renders a standard AmneziaWG .conf file for the named client.
func ClientAWGConf(store *db.Store, opts setup.Options, name string) (string, error) {
	client, err := findClient(store, name)
	if err != nil {
		return "", err
	}
	settings, err := setup.Load(store, opts)
	if err != nil {
		return "", err
	}
	conf := core.GenerateAmneziaWGConf(*client, settings)
	if conf == "" {
		return "", fmt.Errorf("client %s has no AmneziaWG private key", client.Name)
	}
	return conf, nil
}

// SetClientProtocols makes an explicit allowlist: off stays off for the client.
func SetClientProtocols(ctx context.Context, store *db.Store, opts setup.Options, name string, protocols []string) (*ClientView, error) {
	sanitized, err := config.CleanProtocols(protocols)
	if err != nil {
		return nil, err
	}
	if len(sanitized) == 0 {
		return nil, errors.New("at least one protocol is required; --inherit goes back to the server set")
	}
	client, err := findClient(store, name)
	if err != nil {
		return nil, err
	}
	if _, err := core.UpdateClientProtocols(store, client.UUID, sanitized); err != nil {
		return nil, err
	}
	if err := setup.Reload(ctx); err != nil {
		return nil, fmt.Errorf("rebuild configs: %w", err)
	}
	return clientViewAfter(ctx, store, opts, client.UUID)
}

// InheritClientProtocols clears the explicit choice: the server's set flows again.
func InheritClientProtocols(ctx context.Context, store *db.Store, opts setup.Options, name string) (*ClientView, error) {
	client, err := findClient(store, name)
	if err != nil {
		return nil, err
	}
	if _, err := core.InheritClientProtocols(store, client.UUID); err != nil {
		return nil, err
	}
	if err := setup.Reload(ctx); err != nil {
		return nil, fmt.Errorf("rebuild configs: %w", err)
	}
	return clientViewAfter(ctx, store, opts, client.UUID)
}

// SetClientDisabled disables or re-enables a client while preserving its UUID, AWG keys, and subscription token.
func SetClientDisabled(ctx context.Context, store *db.Store, opts setup.Options, name string, disabled bool) (*ClientView, error) {
	client, err := findClient(store, name)
	if err != nil {
		return nil, err
	}
	if _, err := core.SetClientDisabled(store, client.UUID, disabled); err != nil {
		return nil, err
	}
	if err := setup.Reload(ctx); err != nil {
		return nil, fmt.Errorf("rebuild configs: %w", err)
	}
	return clientViewAfter(ctx, store, opts, client.UUID)
}

// SetClientEgress sets a per-client egress override ("direct" to bypass node WARP egress, or "inherit"/"" to follow the node).
func SetClientEgress(ctx context.Context, store *db.Store, opts setup.Options, name, egress string) (*ClientView, error) {
	client, err := findClient(store, name)
	if err != nil {
		return nil, err
	}
	if _, err := core.SetClientEgress(store, client.UUID, egress); err != nil {
		return nil, err
	}
	if err := setup.Reload(ctx); err != nil {
		return nil, fmt.Errorf("rebuild configs: %w", err)
	}
	return clientViewAfter(ctx, store, opts, client.UUID)
}

// SetMTProtoTLSDomain enables FakeTLS with a third-party domain to impersonate (unique SNI, must answer 443); empty disables the branch.
func SetMTProtoTLSDomain(ctx context.Context, store *db.Store, opts setup.Options, domain string) (string, error) {
	domain = strings.ToLower(strings.TrimSpace(domain))
	if domain == "" {
		if err := store.SetSetting("mtproto_tls_domain", ""); err != nil {
			return "", err
		}
		if err := setup.Reload(ctx); err != nil {
			return "", fmt.Errorf("rebuild configs: %w", err)
		}
		return "", nil
	}

	settings, err := setup.Load(store, opts)
	if err != nil {
		return "", err
	}
	if domain == strings.ToLower(strings.TrimSpace(settings.Domain)) {
		return "", fmt.Errorf("tls domain must not equal the node domain %q", settings.Domain)
	}
	if domain == strings.ToLower(strings.TrimSpace(settings.RealityServerName)) {
		return "", fmt.Errorf("tls domain must not equal the reality SNI %q: one SNI can hold only one map key", settings.RealityServerName)
	}
	ips, lookupErr := net.LookupIP(domain)
	if lookupErr != nil || len(ips) == 0 {
		return "", fmt.Errorf("tls domain %q does not resolve: %w", domain, lookupErr)
	}
	conn, dialErr := net.DialTimeout("tcp", net.JoinHostPort(domain, "443"), 5*time.Second)
	if dialErr != nil {
		return "", fmt.Errorf("tls domain %q is not reachable on 443 from here: %w", domain, dialErr)
	}
	_ = conn.Close()

	if err := store.SetSetting("mtproto_tls_domain", domain); err != nil {
		return "", err
	}
	if err := setup.Reload(ctx); err != nil {
		return "", fmt.Errorf("rebuild configs: %w", err)
	}
	return domain, nil
}

// SetRealitySNI is transport data: it changes the rev, every subscription re-issues, and the host must differ from the FakeTLS domain.
func SetRealitySNI(ctx context.Context, store *db.Store, opts setup.Options, host string) (string, error) {
	host = strings.ToLower(strings.TrimSpace(host))
	if host == "" {
		return "", errors.New("reality SNI is required: the reality handshake needs a face")
	}
	settings, err := setup.Load(store, opts)
	if err != nil {
		return "", err
	}
	if host == strings.ToLower(strings.TrimSpace(settings.MTProtoTLSDomain)) {
		return "", fmt.Errorf("reality SNI must not equal the mtproto tls domain %q: one SNI can hold only one map key", settings.MTProtoTLSDomain)
	}
	t := *settings.Transport
	t.RealityServerName = host
	if err := t.Validate(); err != nil {
		return "", err
	}
	settings.Transport.RealityServerName = host
	if err := setup.SaveTransport(store, settings.Transport); err != nil {
		return "", err
	}
	if err := setup.Reload(ctx); err != nil {
		return "", fmt.Errorf("rebuild configs: %w", err)
	}
	return settings.Transport.Rev(), nil
}

func clientViewAfter(ctx context.Context, store *db.Store, opts setup.Options, uuid string) (*ClientView, error) {
	client, err := store.GetClientByUUID(uuid)
	if err != nil {
		return nil, err
	}
	settings, err := setup.Load(store, opts)
	if err != nil {
		return nil, err
	}
	view := NewClientView(*client, settings.HTTPSHost(), settings.Transport)
	return &view, nil
}

// DeleteClient removes the client by name or UUID, including its subscription files, and rebuilds the configs.
func DeleteClient(ctx context.Context, store *db.Store, opts setup.Options, name string) error {
	if name == "" {
		return errors.New("client name or UUID is required")
	}
	client, err := findClient(store, name)
	if err != nil {
		return err
	}
	if err := core.DeleteClient(store, client.UUID); err != nil {
		return err
	}
	return setup.Reload(ctx)
}

// ListClients returns the node's clients plus the fqdn and raw secret link builders need.
func ListClients(ctx context.Context, store *db.Store, opts setup.Options) (*ClientList, error) {
	settings, err := setup.Load(store, opts)
	if err != nil {
		return nil, err
	}
	clients, err := store.GetClients()
	if err != nil {
		return nil, err
	}

	out := &ClientList{Domain: settings.Domain, MTProtoRawSecret: settings.MTProtoRawSecret}
	for _, c := range clients {
		out.Clients = append(out.Clients, NewClientView(c, settings.HTTPSHost(), settings.Transport))
	}
	return out, nil
}

// SyncIP stores the node's public IPv4 (or a forced one) and rebuilds.
func SyncIP(ctx context.Context, store *db.Store, opts setup.Options, forceIP string) (string, error) {
	var newIP string
	if forceIP != "" {
		if err := store.SetSetting("server_ip", forceIP); err != nil {
			return "", err
		}
		newIP = forceIP
	} else {
		ip, _, err := core.SyncServerIP(ctx, store, nil, true)
		if err != nil {
			return "", err
		}
		newIP = ip
	}

	if err := setup.Reload(ctx); err != nil {
		return "", fmt.Errorf("rebuild configs: %w", err)
	}
	return newIP, nil
}

// RenewCert forces issuance and has the daemon reload nginx and sing-box (Hysteria2).
func RenewCert(ctx context.Context, store *db.Store, opts setup.Options) error {
	settings, err := setup.Load(store, opts)
	if err != nil {
		return err
	}

	mgr := acme.New(settings.Domain, settings.Email, opts.CertsDir(), opts.WebRoot)
	if err := mgr.ForceRenew(); err != nil {
		return fmt.Errorf("certificate issuance failed: %w", err)
	}
	return setup.Reload(ctx)
}

// ChangeDomain stores the new fqdn, re-issues the cert, rebuilds all.
func ChangeDomain(ctx context.Context, store *db.Store, opts setup.Options, newDomain string) error {
	newDomain = strings.TrimSpace(strings.ToLower(newDomain))
	if newDomain == "" {
		return errors.New("domain cannot be empty")
	}

	settings, err := setup.Load(store, opts)
	if err != nil {
		return err
	}
	if err := store.SetSetting("domain", newDomain); err != nil {
		return fmt.Errorf("update domain setting: %w", err)
	}

	mgr := acme.New(newDomain, settings.Email, opts.CertsDir(), opts.WebRoot)
	if err := mgr.ForceRenew(); err != nil {
		// Maintain retries in the background; a daemon restart re-runs issuance.
		slog.Warn("TLS certificate request failed", "error", err)
	}

	if err := setup.Reload(ctx); err != nil {
		return fmt.Errorf("rebuild configs: %w", err)
	}
	return nil
}

// Info reports the node's state: version, tag, transport revision, client count and certificate expiry.
func GetInfo(store *db.Store, opts setup.Options) (*Info, error) {
	settings, err := setup.Load(store, opts)
	if err != nil {
		return nil, err
	}

	clients, err := store.GetClients()
	if err != nil {
		return nil, err
	}

	certExpires := ""
	mgr := acme.New(settings.Domain, settings.Email, opts.CertsDir(), opts.WebRoot)
	if expires, err := mgr.Expires(); err == nil {
		certExpires = expires.UTC().Format(time.RFC3339)
	}

	tlsPort := settings.ExternalTLSPort()
	bridgeURL, webproxyURL, mtprotoURL := "", "", ""
	if settings.WebProxyEnabled() && settings.WebProxySecret != "" {
		bridgeURL = links.BridgeURL(settings.Domain, tlsPort, settings.WebProxySecret)
		webproxyURL = links.WebProxyURL(settings.Domain, tlsPort, settings.WebProxySecret)
	}
	if settings.MTProtoRawSecret != "" && settings.MTProtoTLSDomain != "" {
		mtprotoURL = links.TMeProxyURL(settings.Domain, tlsPort,
			links.MTProtoFakeTLSSecret(settings.MTProtoRawSecret, settings.MTProtoTLSDomain))
	}

	dohURL := ""
	if settings.DoHEnabled() {
		dohURL = "https://" + settings.HTTPSHost() + settings.Transport.DoHPath()
	}
	return &Info{
		Version:              config.Version,
		Tag:                  settings.Tag,
		Domain:               settings.Domain,
		TLSPort:              tlsPort,
		TransportRev:         settings.Transport.Rev(),
		Protocols:            settings.Protocols,
		Clients:              len(clients),
		CertExpires:          certExpires,
		Egress:               egressMode(settings),
		Upstream:             upstreamHost(settings.Upstream),
		WebProxyEnabled:      settings.WebProxyEnabled(),
		WebProxyCascaded:     settings.WebProxyCascaded(),
		WebProxyExtraSecrets: settings.WebProxyExtraSecrets,
		TelegramRoute:        settings.TelegramRoute,
		BridgeURL:            bridgeURL,
		WebProxyURL:          webproxyURL,
		MTProtoTLSDomain:     settings.MTProtoTLSDomain,
		MTProtoURL:           mtprotoURL,
		SingBoxVersion:       updater.CurrentVersion(opts.InstallDir),
		SingBoxImageVersion:  updater.ImageVersion(),
		DoHEnabled:           settings.DoHEnabled(),
		DohURL:               dohURL,
	}, nil
}

// RotatePaths regenerates the transport paths and rebuilds; every issued link dies. The reality SNI is an operator choice, not a path, so it carries over.
func RotatePaths(ctx context.Context, store *db.Store, opts setup.Options) (string, error) {
	settings, err := setup.Load(store, opts)
	if err != nil {
		return "", err
	}
	t := transport.Generate()
	t.RealityServerName = settings.RealityServerName
	if err := setup.SaveTransport(store, t); err != nil {
		return "", err
	}
	if err := setup.Reload(ctx); err != nil {
		return "", fmt.Errorf("rebuild configs: %w", err)
	}
	return t.Rev(), nil
}

// SetProtocols replaces the server set; the explicit marker keeps the next daemon start from merging defaults back (which resurrected disabled ones).
func SetProtocols(ctx context.Context, store *db.Store, opts setup.Options, protocols []string) ([]string, error) {
	resolved, err := config.CleanProtocols(protocols)
	if err != nil {
		return nil, err
	}
	if len(resolved) == 0 {
		return nil, errors.New("at least one protocol is required")
	}

	if err := store.SetSettings(map[string]string{"protocols": strings.Join(resolved, ","), "protocols_explicit": "true"}); err != nil {
		return nil, fmt.Errorf("save protocols: %w", err)
	}
	if err := setup.Reload(ctx); err != nil {
		return nil, fmt.Errorf("rebuild configs: %w", err)
	}
	return resolved, nil
}

// SetHysteria2Bandwidth stores the brutal-CC caps; zero values clear them back to BBR.
func SetHysteria2Bandwidth(ctx context.Context, store *db.Store, opts setup.Options, up, down int) error {
	kv := map[string]string{}
	for key, val := range map[string]int{"hysteria2_up_mbps": up, "hysteria2_down_mbps": down} {
		if val < 0 {
			return fmt.Errorf("bandwidth must be >= 0")
		}
		kv[key] = ""
		if val > 0 {
			kv[key] = strconv.Itoa(val)
		}
	}
	if err := store.SetSettings(kv); err != nil {
		return fmt.Errorf("save bandwidth: %w", err)
	}
	if err := setup.Reload(ctx); err != nil {
		return fmt.Errorf("rebuild configs: %w", err)
	}
	return nil
}

// SetHysteria2Obfs switches UDP 443 between the salamander layer and the h3 masquerade posture; an empty password clears obfs. Either side of the switch makes issued hy2 links stale until clients refresh their subscriptions.
func SetHysteria2Obfs(ctx context.Context, store *db.Store, opts setup.Options, password string) error {
	if strings.ContainsFunc(password, func(r rune) bool { return r < 0x21 || r > 0x7e }) {
		return fmt.Errorf("obfs password must be printable ASCII without spaces")
	}
	if len(password) > 128 {
		return fmt.Errorf("obfs password is too long, 128 characters at most")
	}
	if err := store.SetSetting("hysteria2_obfs", password); err != nil {
		return fmt.Errorf("save hysteria2 obfs: %w", err)
	}
	if err := setup.Reload(ctx); err != nil {
		return fmt.Errorf("rebuild configs: %w", err)
	}
	return nil
}

// SetAmneziaWGPort stores the UDP listen port; 0 clears back to the default. The port is not a transport path, so subscriptions re-render but the rev holds.
func SetAmneziaWGPort(ctx context.Context, store *db.Store, opts setup.Options, port int) error {
	settings, err := setup.Load(store, opts)
	if err != nil {
		return err
	}
	value := ""
	if port != 0 {
		if err := config.ValidateAWGPortForHop(port, settings.Hysteria2HopPorts); err != nil {
			return err
		}
		value = strconv.Itoa(port)
	}
	if err := store.SetSetting("awg_port", value); err != nil {
		return fmt.Errorf("save awg port: %w", err)
	}
	if err := setup.Reload(ctx); err != nil {
		return fmt.Errorf("rebuild configs: %w", err)
	}
	return nil
}

// SetTLSPort stores the external TCP port used in client links, subscriptions, DoH, and Telegram proxy URLs;
// 0 or 443 resets to the default 443. Non-443 ports rely on a host iptables REDIRECT onto 443.
func SetTLSPort(ctx context.Context, store *db.Store, opts setup.Options, port int) (int, error) {
	value := ""
	applied := config.DefaultTLSPort
	if port != 0 && port != config.DefaultTLSPort {
		if err := config.ValidateTLSPort(port); err != nil {
			return 0, err
		}
		value = strconv.Itoa(port)
		applied = port
	}
	if err := store.SetSetting("tls_port", value); err != nil {
		return 0, fmt.Errorf("save tls port: %w", err)
	}
	if err := setup.Reload(ctx); err != nil {
		return 0, fmt.Errorf("rebuild configs: %w", err)
	}
	return applied, nil
}

// SetDoHEnabled turns CoreDNS and the nginx private DoH endpoint on or off.
func SetDoHEnabled(ctx context.Context, store *db.Store, opts setup.Options, enabled bool) error {
	value := ""
	if !enabled {
		value = "1"
	}
	if err := store.SetSetting("doh_disabled", value); err != nil {
		return fmt.Errorf("save doh state: %w", err)
	}
	if err := setup.Reload(ctx); err != nil {
		return fmt.Errorf("rebuild configs: %w", err)
	}
	return nil
}

// SetWebProxyEnabled turns the Telegram Web Proxy bridge (tproxy-server, mtproto-proxy, and nginx /?bridge=) on or off.
// The stored webproxy_secret stays intact, so re-enabling restores the same bridge and tg://webproxy URLs.
func SetWebProxyEnabled(ctx context.Context, store *db.Store, opts setup.Options, enabled bool) error {
	value := ""
	if !enabled {
		value = "1"
	}
	if err := store.SetSetting("webproxy_disabled", value); err != nil {
		return fmt.Errorf("save webproxy state: %w", err)
	}
	if err := setup.Reload(ctx); err != nil {
		return fmt.Errorf("rebuild configs: %w", err)
	}
	return nil
}

// SetTelegramRoute toggles cascade-aware Telegram routing:
// on cascade entry nodes, pins Telegram CIDRs/domains and Web Proxy Bridge through upstream;
// on WARP exit nodes, routes Telegram CIDRs/domains and cascaded webproxy (127.0.0.1:2398) direct instead of through WARP.
func SetTelegramRoute(ctx context.Context, store *db.Store, opts setup.Options, enabled bool) error {
	value := ""
	if enabled {
		value = "1"
	}
	if err := store.SetSetting("telegram_route", value); err != nil {
		return fmt.Errorf("save telegram_route: %w", err)
	}
	if err := setup.Reload(ctx); err != nil {
		return fmt.Errorf("rebuild configs: %w", err)
	}
	return nil
}

// SetWebProxyExtraSecrets stores additional 16-byte hex secrets accepted by local mtproto-proxy (-S),
// allowing cascade entry nodes to forward tproxy-server traffic to this node's mtproto-proxy.
func SetWebProxyExtraSecrets(ctx context.Context, store *db.Store, opts setup.Options, secrets []string) ([]string, error) {
	cleaned, err := config.CleanWebProxySecrets(secrets)
	if err != nil {
		return nil, err
	}
	if err := store.SetSetting("webproxy_extra_secrets", strings.Join(cleaned, ",")); err != nil {
		return nil, fmt.Errorf("save webproxy_extra_secrets: %w", err)
	}
	if err := setup.Reload(ctx); err != nil {
		return nil, fmt.Errorf("rebuild configs: %w", err)
	}
	return cleaned, nil
}

// SetUpstream routes all client traffic through other nodes' hy2:// or vless:// links (cascade), first link preferred;
// no links goes back to direct.
func SetUpstream(ctx context.Context, store *db.Store, opts setup.Options, links []string) error {
	for _, link := range links {
		if _, err := singbox.UpstreamOutbound(link); err != nil {
			return err
		}
	}
	if err := store.SetSetting("upstream", strings.Join(links, "\n")); err != nil {
		return fmt.Errorf("save upstream: %w", err)
	}
	return setup.Reload(ctx)
}

// SetEgress registers a Cloudflare WARP device and makes client traffic exit through it; clear goes back to the node's own address.
func SetEgress(ctx context.Context, store *db.Store, clear bool) error {
	value := ""
	if !clear {
		acc, err := core.RegisterWARP(ctx)
		if err != nil {
			return err
		}
		b, _ := json.Marshal(acc)
		value = string(b)
	}
	if err := store.SetSetting("egress", value); err != nil {
		return fmt.Errorf("save egress: %w", err)
	}
	return setup.Reload(ctx)
}

// SetHysteria2HopPorts stores the Hysteria2 UDP port-hopping range ("from:to"); an empty range resets to the default.
// Subscriptions re-render immediately, while the host DNAT and ufw must be re-applied with HOP=<range>.
func SetHysteria2HopPorts(ctx context.Context, store *db.Store, opts setup.Options, hopRange string) (string, error) {
	settings, err := setup.Load(store, opts)
	if err != nil {
		return "", err
	}
	value := config.Hysteria2HopPortsDefault
	if strings.TrimSpace(hopRange) != "" {
		validated, err := config.ParseAndValidateHopPorts(hopRange, settings.AmneziaWGPort())
		if err != nil {
			return "", err
		}
		value = validated
	}
	if err := store.SetSetting("hysteria2_hop_ports", value); err != nil {
		return "", fmt.Errorf("save hysteria2 hop ports: %w", err)
	}
	if err := setup.Reload(ctx); err != nil {
		return "", fmt.Errorf("rebuild configs: %w", err)
	}
	return value, nil
}

// SetCert installs a custom certificate after checking the key matches it and it covers the node domain, then has the daemon reload nginx and sing-box.
func SetCert(ctx context.Context, store *db.Store, opts setup.Options, certData, keyData []byte) (string, error) {
	settings, err := setup.Load(store, opts)
	if err != nil {
		return "", err
	}
	pair, err := tls.X509KeyPair(certData, keyData)
	if err != nil {
		return "", fmt.Errorf("certificate and key do not form a pair: %w", err)
	}
	if err := pair.Leaf.VerifyHostname(settings.Domain); err != nil {
		return "", fmt.Errorf("certificate does not cover %s: %w", settings.Domain, err)
	}

	certsDir := opts.CertsDir()
	if err := os.MkdirAll(certsDir, 0o755); err != nil {
		return "", err
	}
	if err := config.WriteFileAtomic(filepath.Join(certsDir, settings.Domain+".crt"), certData, 0o644); err != nil {
		return "", err
	}
	if err := config.WriteFileAtomic(filepath.Join(certsDir, settings.Domain+".key"), keyData, 0o600); err != nil {
		return "", err
	}
	return settings.Domain, setup.Reload(ctx)
}

// SwitchSingbox installs a sing-box release and has the daemon restart onto it now; a reload alone keeps the old binary running.
func SwitchSingbox(ctx context.Context, opts setup.Options, version string) error {
	if err := updater.InstallSingboxVersion(ctx, version, filepath.Join(opts.InstallDir, "bin", "sing-box")); err != nil {
		return err
	}
	return setup.Reload(ctx, "sing-box")
}

// ResetSingbox removes the volume-installed sing-box override and restarts onto the patched image binary.
func ResetSingbox(ctx context.Context, opts setup.Options) (bool, error) {
	removed, err := updater.ResetToImage(opts.InstallDir)
	if err != nil {
		return false, err
	}
	if removed {
		if err := setup.Reload(ctx, "sing-box"); err != nil {
			return true, err
		}
	}
	return removed, nil
}

// ExportBackup snapshots the database to backup_<timestamp>.db in the data directory and returns its path.
func ExportBackup(store *db.Store, opts setup.Options) (string, error) {
	backupFile := filepath.Join(opts.DataDir, "backup_"+time.Now().Format("20060102_150405")+".db")
	if err := store.Backup(backupFile); err != nil {
		return "", fmt.Errorf("write backup: %w", err)
	}
	return backupFile, nil
}

// Backups lists the backup files ExportBackup left in the data directory.
func Backups(opts setup.Options) ([]string, error) {
	return filepath.Glob(filepath.Join(opts.DataDir, "backup_*.db"))
}

// ImportBackup replaces the node state with a backup's and rebuilds from it.
func ImportBackup(ctx context.Context, store *db.Store, opts setup.Options, file string) error {
	if err := store.Restore(file); err != nil {
		return fmt.Errorf("restore database: %w", err)
	}
	return setup.Reload(ctx)
}

func egressMode(s config.Settings) string {
	switch {
	case s.Upstream != "":
		return "upstream"
	case s.Egress != "":
		return "warp"
	default:
		return "direct"
	}
}

// upstreamHost lists scheme and host:port per upstream without passwords.
func upstreamHost(setting string) string {
	var hosts []string
	for _, link := range singbox.UpstreamLinks(setting) {
		u, err := url.Parse(link)
		if err != nil {
			continue
		}
		kind := u.Scheme
		if kind == "vless" {
			q := u.Query()
			if t := q.Get("type"); t != "" && t != "tcp" {
				kind += "+" + t
			} else if s := q.Get("security"); s != "" {
				kind += "+" + s
			}
		}
		hosts = append(hosts, kind+"://"+u.Host)
	}
	return strings.Join(hosts, ", ")
}
