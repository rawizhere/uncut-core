// Package nodeops holds the node commands' business logic as plain functions over (store, options); cmd/uncut keeps only flag parsing and output.
package nodeops

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/rawizhere/uncut-core/internal/acme"
	"github.com/rawizhere/uncut-core/internal/config"
	"github.com/rawizhere/uncut-core/internal/core"
	"github.com/rawizhere/uncut-core/internal/db"
	"github.com/rawizhere/uncut-core/internal/links"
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

// DNSUpdate describes which DNS settings to change; empty slices clear to defaults.
type DNSUpdate struct {
	SetUpstreams bool
	Upstreams    []string
	SetAWGDNS    bool
	AWGDNS       []string
}

// SetDNS validates and updates CoreDNS forward upstreams and/or AmneziaWG client DNS servers in SQLite.
func SetDNS(ctx context.Context, store *db.Store, upd DNSUpdate) error {
	var upstreams, awgDNS []string
	if upd.SetUpstreams {
		upstreams = make([]string, 0, len(upd.Upstreams))
		for _, raw := range upd.Upstreams {
			u := strings.TrimSpace(raw)
			if u == "" || strings.ContainsAny(u, " \t\r\n{}#\",;") {
				return fmt.Errorf("invalid CoreDNS upstream %q", u)
			}
			upstreams = append(upstreams, u)
		}
	}
	if upd.SetAWGDNS {
		awgDNS = make([]string, 0, len(upd.AWGDNS))
		for _, raw := range upd.AWGDNS {
			ip := strings.TrimSpace(raw)
			if _, err := netip.ParseAddr(ip); err != nil {
				return fmt.Errorf("invalid AWG DNS IP %q: %w", ip, err)
			}
			awgDNS = append(awgDNS, ip)
		}
	}
	if upd.SetUpstreams {
		if err := store.SetSetting("dns_upstreams", strings.Join(upstreams, ",")); err != nil {
			return fmt.Errorf("save dns_upstreams: %w", err)
		}
	}
	if upd.SetAWGDNS {
		if err := store.SetSetting("awg_dns", strings.Join(awgDNS, ",")); err != nil {
			return fmt.Errorf("save awg_dns: %w", err)
		}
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
