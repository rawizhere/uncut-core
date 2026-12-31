// Package nodeops implements node and client operations over a local store and a reloader seam.
package nodeops

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/rawizhere/uncut-core/internal/acme"
	"github.com/rawizhere/uncut-core/internal/config"
	"github.com/rawizhere/uncut-core/internal/db"
	"github.com/rawizhere/uncut-core/internal/links"
	"github.com/rawizhere/uncut-core/internal/setup"
	"github.com/rawizhere/uncut-core/internal/singbox"
	"github.com/rawizhere/uncut-core/internal/transport"
	"github.com/rawizhere/uncut-core/internal/updater"
)

// DaemonAddr is the daemon's read-only loopback health listener.
const DaemonAddr = "127.0.0.1:8088"

// Reloader notifies the daemon to rebuild configs and optionally restart named child processes.
type Reloader interface {
	Reload(ctx context.Context, restart ...string) error
	ForceReload(ctx context.Context) error
}

// socketReloader posts to the daemon's private control socket.
type socketReloader struct{ path string }

func (r socketReloader) Reload(ctx context.Context, restart ...string) error {
	return r.request(ctx, false, restart)
}

func (r socketReloader) ForceReload(ctx context.Context) error {
	return r.request(ctx, true, nil)
}

func (r socketReloader) request(ctx context.Context, force bool, restart []string) error {
	q := url.Values{}
	if force {
		q.Set("force", "1")
	}
	if len(restart) > 0 {
		q.Set("restart", strings.Join(restart, ","))
	}
	u := "http://daemon/reload"
	if enc := q.Encode(); enc != "" {
		u += "?" + enc
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, nil)
	if err != nil {
		return err
	}
	transport := &http.Transport{
		DisableKeepAlives: true,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "unix", r.path)
		},
	}
	resp, err := (&http.Client{Timeout: reloadTimeout, Transport: transport}).Do(req)
	if err != nil {
		var op *net.OpError
		if !errors.As(err, &op) || op.Op != "dial" {
			return fmt.Errorf("the daemon did not confirm the change, saved settings stay saved; check raw doctor: %w", err)
		}
		return fmt.Errorf("daemon not reachable, the change is saved and applies on its next start: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusNoContent {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("daemon reload: %s", strings.TrimSpace(string(body)))
	}
	return nil
}

// Node executes node and client operations against one SQLite store and reloader seam.
type Node struct {
	store    *db.Store
	opts     setup.Options
	reloader Reloader
}

// New creates a Node using the control socket reloader unless a custom Reloader is supplied.
func New(store *db.Store, opts setup.Options, reloader ...Reloader) *Node {
	var r Reloader = socketReloader{path: controlSocket(opts)}
	if len(reloader) > 0 && reloader[0] != nil {
		r = reloader[0]
	}
	return &Node{store: store, opts: opts, reloader: r}
}

func (n *Node) Options() setup.Options {
	return n.opts
}

func (n *Node) LoadSettings() (config.Settings, error) {
	return setup.Load(n.store, n.opts)
}

func (n *Node) Clients() ([]config.Client, error) {
	return n.store.GetClients()
}

func (n *Node) ClientByUUID(uuid string) (*config.Client, error) {
	return n.store.GetClientByUUID(uuid)
}

// ClientView is the machine-readable client record printed by `raw add --json` and `raw list --json`.
type ClientView struct {
	Name              string   `json:"name"`
	UUID              string   `json:"uuid"`
	SubHash           string   `json:"sub_hash"`
	Subscription      string   `json:"subscription"`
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
	Version              string   `json:"version"`
	Tag                  string   `json:"tag"`
	Domain               string   `json:"domain"`
	TLSPort              int      `json:"tls_port"`
	TransportRev         string   `json:"transport_rev"`
	Protocols            []string `json:"protocols"`
	Clients              int      `json:"clients"`
	CertExpires          string   `json:"cert_expires"`
	Egress               string   `json:"egress"`
	Upstream             string   `json:"upstream"`
	WebProxyEnabled      bool     `json:"webproxy_enabled"`
	WebProxyCascaded     bool     `json:"webproxy_cascaded,omitempty"`
	WebProxyExtraSecrets []string `json:"webproxy_extra_secrets,omitempty"`
	TelegramRoute        bool     `json:"telegram_route,omitempty"`
	BridgeURL            string   `json:"bridge_url"`
	WebProxyURL          string   `json:"webproxy_url"`
	MTProtoTLSDomain     string   `json:"mtproto_tls_domain"`
	MTProtoURL           string   `json:"mtproto_url"`
	SingBoxVersion       string   `json:"singbox_version"`
	SingBoxImageVersion  string   `json:"singbox_image_version,omitempty"`
	DoHEnabled           bool     `json:"doh_enabled"`
	DohURL               string   `json:"doh_url"`
}

// SetMTProtoTLSDomain enables FakeTLS with a third-party domain answering 443; empty disables the branch.
func (n *Node) SetMTProtoTLSDomain(ctx context.Context, domain string) (string, error) {
	domain = strings.ToLower(strings.TrimSpace(domain))
	if domain == "" {
		if err := n.store.SetSetting(config.KeyMTProtoTLSDomain, ""); err != nil {
			return "", err
		}
		if err := n.reloader.Reload(ctx); err != nil {
			return "", fmt.Errorf("rebuild configs: %w", err)
		}
		return "", nil
	}

	settings, err := n.LoadSettings()
	if err != nil {
		return "", err
	}
	if err := config.ValidateHostname(domain); err != nil {
		return "", err
	}
	if err := config.ValidateSNIPair(settings.Domain, settings.Transport.RealityServerName, domain); err != nil {
		return "", err
	}
	conn, dialErr := (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "tcp", net.JoinHostPort(domain, "443"))
	if dialErr != nil {
		return "", fmt.Errorf("tls domain %q is not reachable on 443 from here: %w", domain, dialErr)
	}
	_ = conn.Close()

	if err := n.store.SetSetting(config.KeyMTProtoTLSDomain, domain); err != nil {
		return "", err
	}
	if err := n.reloader.Reload(ctx); err != nil {
		return "", fmt.Errorf("rebuild configs: %w", err)
	}
	return domain, nil
}

// SetRealitySNI updates the Reality SNI in transport data and rebuilds subscriptions.
func (n *Node) SetRealitySNI(ctx context.Context, host string) (string, error) {
	host = strings.ToLower(strings.TrimSpace(host))
	if host == "" {
		return "", errors.New("reality SNI is required: the reality handshake needs a face")
	}
	settings, err := n.LoadSettings()
	if err != nil {
		return "", err
	}
	if err := config.ValidateSNIPair("", host, settings.MTProtoTLSDomain); err != nil {
		return "", err
	}
	t := *settings.Transport
	t.RealityServerName = host
	if err := t.Validate(); err != nil {
		return "", err
	}
	settings.Transport.RealityServerName = host
	if err := setup.SaveTransport(n.store, settings.Transport); err != nil {
		return "", err
	}
	if err := n.reloader.Reload(ctx); err != nil {
		return "", fmt.Errorf("rebuild configs: %w", err)
	}
	return settings.Transport.Rev(), nil
}

// SyncIP stores the node's public IPv4 (or a forced one) and rebuilds.
func (n *Node) SyncIP(ctx context.Context, forceIP string) (string, error) {
	var newIP string
	if forceIP != "" {
		addr, err := netip.ParseAddr(forceIP)
		if err != nil || !addr.Is4() || addr.IsUnspecified() {
			return "", fmt.Errorf("%q is not an IPv4 address", forceIP)
		}
		if err := n.store.SetSetting(config.KeyServerIP, forceIP); err != nil {
			return "", err
		}
		newIP = forceIP
	} else {
		ip, _, err := setup.SyncServerIP(ctx, n.store, nil, true)
		if err != nil {
			return "", err
		}
		newIP = ip
	}

	if err := n.reloader.Reload(ctx); err != nil {
		return "", fmt.Errorf("rebuild configs: %w", err)
	}
	return newIP, nil
}

// RenewCert forces certificate issuance and asks the daemon to reload nginx and sing-box.
func (n *Node) RenewCert(ctx context.Context) error {
	settings, err := n.LoadSettings()
	if err != nil {
		return err
	}

	mgr := acme.New(settings.Domain, settings.Email, n.opts.CertsDir(), n.opts.WebRoot)
	if err := mgr.ForceRenew(); err != nil {
		return fmt.Errorf("certificate issuance failed: %w", err)
	}
	return n.reloader.Reload(ctx)
}

// ChangeDomain obtains a certificate for the new domain first, so a failed issuance leaves the working domain in place.
func (n *Node) ChangeDomain(ctx context.Context, newDomain string) error {
	newDomain = strings.TrimSpace(strings.ToLower(newDomain))
	if err := config.ValidateHostname(newDomain); err != nil {
		return err
	}

	settings, err := n.LoadSettings()
	if err != nil {
		return err
	}
	if err := config.ValidateSNIPair(newDomain, settings.Transport.RealityServerName, settings.MTProtoTLSDomain); err != nil {
		return err
	}
	mgr := acme.New(newDomain, settings.Email, n.opts.CertsDir(), n.opts.WebRoot)
	if _, err := mgr.Ensure(); err != nil {
		return fmt.Errorf("domain not changed, no valid certificate for %s (its DNS must point here, or place your own pair at %s and %s): %w", newDomain, mgr.CertPath(), mgr.KeyPath(), err)
	}
	if err := n.store.SetSetting(config.KeyDomain, newDomain); err != nil {
		return fmt.Errorf("update domain setting: %w", err)
	}

	if err := n.reloader.Reload(ctx); err != nil {
		return fmt.Errorf("rebuild configs: %w", err)
	}
	return nil
}

// GetInfo reports version, tag, transport revision, client count, URLs, and certificate expiry.
func (n *Node) GetInfo() (*Info, error) {
	settings, err := n.LoadSettings()
	if err != nil {
		return nil, err
	}

	clients, err := n.store.CountClients(context.Background())
	if err != nil {
		return nil, err
	}

	certExpires := ""
	mgr := acme.New(settings.Domain, settings.Email, n.opts.CertsDir(), n.opts.WebRoot)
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

	dohURL := links.DoHURL(settings)
	imageVersion := updater.ImageVersion()
	singboxVersion := imageVersion
	if updater.SingBoxBin(n.opts.InstallDir) != "sing-box" {
		singboxVersion = updater.CurrentVersion(n.opts.InstallDir)
	}
	return &Info{
		Version:              config.Version,
		Tag:                  settings.Tag,
		Domain:               settings.Domain,
		TLSPort:              tlsPort,
		TransportRev:         settings.Transport.Rev(),
		Protocols:            config.ResolveProtocols(settings.Protocols),
		Clients:              clients,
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
		SingBoxVersion:       singboxVersion,
		SingBoxImageVersion:  imageVersion,
		DoHEnabled:           settings.DoHEnabled(),
		DohURL:               dohURL,
	}, nil
}

// RotatePaths regenerates transport paths while preserving Reality SNI, then rebuilds.
func (n *Node) RotatePaths(ctx context.Context) (string, error) {
	settings, err := n.LoadSettings()
	if err != nil {
		return "", err
	}
	t := transport.Generate()
	t.RealityServerName = settings.Transport.RealityServerName
	if err := setup.SaveTransport(n.store, t); err != nil {
		return "", err
	}
	if err := n.reloader.Reload(ctx); err != nil {
		return "", fmt.Errorf("rebuild configs: %w", err)
	}
	return t.Rev(), nil
}

// SetDoHEnabled turns CoreDNS and the nginx private DoH endpoint on or off.
func (n *Node) SetDoHEnabled(ctx context.Context, enabled bool) error {
	if err := n.store.SetSetting(config.KeyDoHDisabled, config.FormatBool(!enabled)); err != nil {
		return fmt.Errorf("save doh state: %w", err)
	}
	if err := n.reloader.Reload(ctx); err != nil {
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

// SetDNS validates and updates CoreDNS forward upstreams and AmneziaWG client DNS servers.
func (n *Node) SetDNS(ctx context.Context, upd DNSUpdate) error {
	var upstreams, awgDNS []string
	var err error
	if upd.SetUpstreams {
		upstreams, err = config.ValidateDNSUpstreams(upd.Upstreams)
		if err != nil {
			return err
		}
	}
	if upd.SetAWGDNS {
		awgDNS, err = config.ValidateAWGDNS(upd.AWGDNS)
		if err != nil {
			return err
		}
	}
	updates := map[string]string{}
	if upd.SetUpstreams {
		updates[config.KeyDNSUpstreams] = strings.Join(upstreams, ",")
	}
	if upd.SetAWGDNS {
		updates[config.KeyAWGDNS] = strings.Join(awgDNS, ",")
	}
	if len(updates) > 0 {
		if err := n.store.SetSettings(updates); err != nil {
			return fmt.Errorf("save dns settings: %w", err)
		}
	}
	if err := n.reloader.Reload(ctx); err != nil {
		return fmt.Errorf("rebuild configs: %w", err)
	}
	return nil
}

// SetWebProxyEnabled toggles tproxy-server, mtproto-proxy, and nginx /?bridge= while keeping webproxy_secret.
func (n *Node) SetWebProxyEnabled(ctx context.Context, enabled bool) error {
	if err := n.store.SetSetting(config.KeyWebProxyDisabled, config.FormatBool(!enabled)); err != nil {
		return fmt.Errorf("save webproxy state: %w", err)
	}
	if err := n.reloader.Reload(ctx); err != nil {
		return fmt.Errorf("rebuild configs: %w", err)
	}
	return nil
}

// SetTelegramRoute toggles cascade-aware Telegram routing on entry and WARP exit nodes.
func (n *Node) SetTelegramRoute(ctx context.Context, enabled bool) error {
	if err := n.store.SetSetting(config.KeyTelegramRoute, config.FormatBool(enabled)); err != nil {
		return fmt.Errorf("save telegram_route: %w", err)
	}
	if err := n.reloader.Reload(ctx); err != nil {
		return fmt.Errorf("rebuild configs: %w", err)
	}
	return nil
}

// SetWebProxyExtraSecrets stores extra 32-hex secrets accepted by local mtproto-proxy.
func (n *Node) SetWebProxyExtraSecrets(ctx context.Context, secrets []string) ([]string, error) {
	cleaned, err := config.CleanWebProxySecrets(secrets)
	if err != nil {
		return nil, err
	}
	if err := n.store.SetSetting(config.KeyWebProxyExtraSecrets, strings.Join(cleaned, ",")); err != nil {
		return nil, fmt.Errorf("save webproxy_extra_secrets: %w", err)
	}
	if err := n.reloader.Reload(ctx); err != nil {
		return nil, fmt.Errorf("rebuild configs: %w", err)
	}
	return cleaned, nil
}

// SetUpstream routes client traffic through hy2:// or vless:// links in priority order; empty clears to direct.
func (n *Node) SetUpstream(ctx context.Context, upstreamLinks []string) error {
	for _, link := range upstreamLinks {
		if _, err := singbox.UpstreamOutbound(link); err != nil {
			return err
		}
	}
	if err := n.store.SetSetting(config.KeyUpstream, strings.Join(upstreamLinks, "\n")); err != nil {
		return fmt.Errorf("save upstream: %w", err)
	}
	return n.reloader.Reload(ctx)
}

// SetEgress registers a Cloudflare WARP device or clears egress back to direct.
func (n *Node) SetEgress(ctx context.Context, clear bool) error {
	value := ""
	if !clear {
		acc, err := registerWARP(ctx)
		if err != nil {
			return err
		}
		b, _ := json.Marshal(acc)
		value = string(b)
	}
	if err := n.store.SetSetting(config.KeyEgress, value); err != nil {
		return fmt.Errorf("save egress: %w", err)
	}
	return n.reloader.Reload(ctx)
}

// SetHysteria2HopPorts stores the Hysteria2 UDP hop range ("from:to"); empty resets to default.
func (n *Node) SetHysteria2HopPorts(ctx context.Context, hopRange string) (string, error) {
	settings, err := n.LoadSettings()
	if err != nil {
		return "", err
	}
	if strings.TrimSpace(hopRange) == "" {
		hopRange = config.Hysteria2HopPortsDefault
	}
	value, err := config.ParseAndValidateHopPorts(hopRange, settings.AmneziaWGPort())
	if err != nil {
		return "", err
	}
	if err := n.store.SetSetting(config.KeyHysteria2HopPorts, value); err != nil {
		return "", fmt.Errorf("save hysteria2 hop ports: %w", err)
	}
	if err := n.reloader.Reload(ctx); err != nil {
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
