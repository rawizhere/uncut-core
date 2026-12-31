package config

import (
	"cmp"
	"encoding/hex"
	"fmt"
	"log/slog"
	"net"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/rawizhere/uncut-core/internal/transport"
)

type AppConfig struct {
	Domain string
	Email  string
	// No default on purpose: unset TAG renders no tag token on labels.
	Tag       string
	Timezone  string
	Clients   string
	LogLevel  string
	Bandwidth string
}

// Version is a fallback for plain go build; images inject the tag with -ldflags -X.
var Version = "3.2.0"

// LoadAppConfig reads the process environment; compose's env_file supplies deployments/.env.
func LoadAppConfig() *AppConfig {
	return &AppConfig{
		Domain:    os.Getenv("DOMAIN"),
		Email:     os.Getenv("EMAIL"),
		Tag:       os.Getenv("TAG"),
		Timezone:  cmp.Or(os.Getenv("TZ"), "Europe/Moscow"),
		Clients:   os.Getenv("CLIENTS"),
		LogLevel:  cmp.Or(os.Getenv("LOG_LEVEL"), "info"),
		Bandwidth: os.Getenv("BANDWIDTH"),
	}
}

func InitLogger(level string) {
	var parsed slog.Level
	if err := parsed.UnmarshalText([]byte(strings.TrimSpace(level))); err != nil {
		parsed = slog.LevelInfo
	}

	// Logs go to stderr; --json output on stdout must stay parseable.
	handler := slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: parsed})
	slog.SetDefault(slog.New(handler))
}

type InboundProtocol string

const (
	ProtoXHTTPStealth     InboundProtocol = "xhttp-stealth"
	ProtoVLESSWS          InboundProtocol = "vless-ws"
	ProtoVLESSHTTPUpgrade InboundProtocol = "vless-httpupgrade"
	ProtoVLESSGRPC        InboundProtocol = "vless-grpc"
	ProtoVLESSReality     InboundProtocol = "vless-reality"
	ProtoHysteria2        InboundProtocol = "hysteria2"
	ProtoAmneziaWG        InboundProtocol = "amneziawg"
)

// Ports are the fixed loopback listeners behind the 443 split, named once for sing-box, nginx, the daemon and doctor.
var Ports = LoopbackPorts{
	WS: 10001, XHTTP: 10002, GRPC: 10003, Upgrade: 10004,
	Reality: 8443, RealityProxyStrip: 18443,
	HTTPSBackend: 8442, HTTPSFallback: 8440, Stock404: 8441,
	MTProtoBridge: 2398, MTProtoTLS: 2399, MTProtoProxyStrip: 12399, MTProtoCascade: 2397,
	DoH: 3053, EgressProbe: 2400,
}

// DefaultCoreDNSUpstreams are DoT resolvers avoiding RU plain UDP/53 interception.
var DefaultCoreDNSUpstreams = []string{"tls://9.9.9.9", "tls://8.8.8.8", "tls://1.1.1.1"}

// DefaultAWGDNS lists the DNS servers written to AmneziaWG .conf files.
var DefaultAWGDNS = []string{"9.9.9.9", "149.112.112.112"}

type LoopbackPorts struct {
	WS, XHTTP, GRPC, Upgrade int
	// Reality is the reality inbound; RealityProxyStrip strips the stream proxy_protocol header before forwarding to Reality.
	Reality, RealityProxyStrip int
	// HTTPSBackend receives proxy_protocol traffic from the 443 splitter; HTTPSFallback serves direct loopback handshakes without proxy_protocol.
	HTTPSBackend, HTTPSFallback int
	// Stock404 is the nginx loopback 404 shown for unauthenticated h3 probes and wrong bridge capabilities.
	Stock404 int
	// MTProtoBridge is the plain mtproto-proxy only tproxy reaches; MTProtoTLS the sing-box FakeTLS inbound; MTProtoProxyStrip strips proxy_protocol; MTProtoCascade is the sing-box direct inbound forwarding tproxy through upstream.
	MTProtoBridge, MTProtoTLS, MTProtoProxyStrip, MTProtoCascade int
	DoH                                                          int
	// EgressProbe is the socks inbound raw doctor reaches the upstream or WARP through, past every routing rule.
	EgressProbe int
}

// ProtocolPort returns the loopback TCP inbound port of a protocol.
func ProtocolPort(p string) (int, bool) {
	switch InboundProtocol(p) {
	case ProtoVLESSWS:
		return Ports.WS, true
	case ProtoXHTTPStealth:
		return Ports.XHTTP, true
	case ProtoVLESSGRPC:
		return Ports.GRPC, true
	case ProtoVLESSHTTPUpgrade:
		return Ports.Upgrade, true
	case ProtoVLESSReality:
		return Ports.Reality, true
	default:
		return 0, false
	}
}

// DefaultProtocols is the one protocol list: every known protocol, on by default, in render order.
var DefaultProtocols = []InboundProtocol{
	ProtoXHTTPStealth,
	ProtoVLESSWS,
	ProtoVLESSHTTPUpgrade,
	ProtoVLESSGRPC,
	ProtoVLESSReality,
	ProtoHysteria2,
	ProtoAmneziaWG,
}

func isValidProtocol(p string) bool {
	return slices.Contains(DefaultProtocols, InboundProtocol(p))
}

// DefaultProtocolNames is DefaultProtocols in the stored string form.
func DefaultProtocolNames() []string {
	out := make([]string, len(DefaultProtocols))
	for i, p := range DefaultProtocols {
		out[i] = string(p)
	}
	return out
}

// CleanProtocols trims, drops empties and duplicates, and rejects unknown names.
func CleanProtocols(raw []string) ([]string, error) {
	out := make([]string, 0, len(raw))
	for _, p := range raw {
		p = strings.TrimSpace(p)
		if p == "" || slices.Contains(out, p) {
			continue
		}
		if !isValidProtocol(p) {
			return nil, fmt.Errorf("unknown protocol %q", p)
		}
		out = append(out, p)
	}
	return out, nil
}

// ResolveProtocols is the server's active set: unknown names are skipped so a stored list never breaks rendering; empty means defaults.
func ResolveProtocols(raw []string) []string {
	known := slices.DeleteFunc(slices.Clone(raw), func(p string) bool { return !isValidProtocol(strings.TrimSpace(p)) })
	out, _ := CleanProtocols(known)
	if len(out) == 0 {
		return DefaultProtocolNames()
	}
	return out
}

// EffectiveProtocols returns a client's active protocols intersected with the server set.
func EffectiveProtocols(c Client, serverRaw []string) []string {
	return EffectiveProtocolsForServer(c, ResolveProtocols(serverRaw))
}

// EffectiveProtocolsForServer computes effective protocols against a pre-resolved server list.
func EffectiveProtocolsForServer(c Client, server []string) []string {
	if c.Disabled {
		return nil
	}
	protos := c.Protocols
	if !c.ProtocolsExplicit {
		protos = append(slices.Clone(protos), server...)
	}
	out := make([]string, 0, len(server))
	for _, p := range protos {
		if slices.Contains(server, p) && !slices.Contains(out, p) {
			out = append(out, p)
		}
	}
	return out
}

type Client struct {
	UUID     string `json:"uuid"`
	Name     string `json:"name"`
	Password string `json:"password"`
	SubHash  string `json:"sub_hash"`
	// ProtocolsExplicit true: the list is an allowlist; false: a snapshot that inherits the server's set.
	ProtocolsExplicit bool     `json:"protocols_explicit,omitempty"`
	Protocols         []string `json:"protocols"`
	Disabled          bool     `json:"disabled,omitempty"`
	// Egress overrides node WARP egress when set to "direct"; empty inherits node egress.
	Egress    string    `json:"egress,omitempty"`
	CreatedAt time.Time `json:"created_at"`
	// AWG is the AmneziaWG peer material; nil until the node's bootstrap backfills it.
	AWG *ClientAWG `json:"awg,omitempty"`
}

// ClientAWG is the per-client AmneziaWG peer material; the private key exists only to render the client's own link.
type ClientAWG struct {
	PrivKey string `json:"priv_key"`
	PubKey  string `json:"pub_key"`
	PSK     string `json:"psk"`
	IP      string `json:"ip"`
}

type Settings struct {
	Domain            string `json:"domain,omitempty"`
	IP                string `json:"ip,omitempty"`
	Tag               string `json:"tag,omitempty"`
	Email             string `json:"email,omitempty"`
	RealityPrivKey    string `json:"reality_priv_key,omitempty"`
	RealityPubKey     string `json:"reality_pub_key,omitempty"`
	RealityShortID    string `json:"reality_short_id,omitempty"`
	RealityServerName string `json:"reality_server_name,omitempty"`
	// Hysteria2Obfs: salamander obfs password; empty renders no obfs block.
	Hysteria2Obfs string `json:"hysteria2_obfs,omitempty"`
	// Hysteria2HopPorts: client port-hopping range; set only when the host DNATs it onto 443.
	Hysteria2HopPorts string `json:"hysteria2_hop_ports,omitempty"`
	// Hysteria2UpMbps/DownMbps: server brutal-CC bandwidth caps; empty renders no fields and keeps BBR.
	Hysteria2UpMbps   string   `json:"hysteria2_up_mbps,omitempty"`
	Hysteria2DownMbps string   `json:"hysteria2_down_mbps,omitempty"`
	Protocols         []string `json:"protocols,omitempty"`
	MTProtoRawSecret  string   `json:"mtproto_raw_secret,omitempty"`
	// WebProxySecret: the tproxy bridge's own 16 bytes, so a leaked webproxy link cannot open the FakeTLS branch.
	WebProxySecret string `json:"webproxy_secret,omitempty"`
	// WebProxyDisabled turns off tproxy-server, mtproto-proxy, and the nginx /?bridge= route while preserving WebProxySecret.
	WebProxyDisabled bool `json:"webproxy_disabled,omitempty"`
	// DoHDisabled turns off coredns and the nginx DoH endpoint to save ~30-50 MiB RAM on exit nodes.
	DoHDisabled bool `json:"doh_disabled,omitempty"`
	// DNSUpstreams overrides CoreDNS forward upstreams (defaults to DefaultCoreDNSUpstreams).
	DNSUpstreams []string `json:"dns_upstreams,omitempty"`
	// AWGDNS overrides DNS servers in generated AmneziaWG .conf files (defaults to DefaultAWGDNS).
	AWGDNS []string `json:"awg_dns,omitempty"`
	// WebProxyExtraSecrets holds additional 16-byte hex secrets accepted by mtproto-proxy (-S), e.g. from cascade entry nodes.
	WebProxyExtraSecrets []string `json:"webproxy_extra_secrets,omitempty"`
	// TelegramRoute toggles cascade-aware Telegram routing: on entry nodes, forces Telegram CIDRs/domains and Web Proxy through upstream; on WARP exit nodes, routes Telegram CIDRs/domains and cascaded webproxy direct (bypassing WARP).
	TelegramRoute bool `json:"telegram_route,omitempty"`
	// Upstream holds hy2:// links to other nodes, one per line, first preferred; set, client traffic leaves through them (cascade).
	Upstream string `json:"upstream,omitempty"`
	// Egress holds a WARPAccount as JSON; set and no Upstream, client traffic exits through Cloudflare WARP, never the node's own address.
	Egress string `json:"egress,omitempty"`
	// Fingerprint is the uTLS fingerprint clients put in their ClientHello; a client-side parameter, the server never sees it.
	Fingerprint string `json:"fingerprint,omitempty"`
	// MTProtoTLSDomain is the optional third-party domain for the FakeTLS branch. Empty means the branch is off.
	MTProtoTLSDomain string `json:"mtproto_tls_domain,omitempty"`
	// AmneziaWG server keys: the tunnel curve25519 pair and the 3.x header protection key.
	AmneziaWGPrivKey   string   `json:"awg_priv_key,omitempty"`
	AmneziaWGPubKey    string   `json:"awg_pub_key,omitempty"`
	AmneziaWGHeaderKey string   `json:"awg_header_key,omitempty"`
	AmneziaWGObfs      *AWGObfs `json:"awg_obfs,omitempty"`
	// LogLevel controls sing-box log verbosity (default "warn").
	LogLevel string `json:"log_level,omitempty"`
	// AWGPort is the stored awg_port setting; 0 means the default listen port.
	AWGPort int `json:"awg_port,omitempty"`
	// TLSPort is the external TCP port clients connect to; 0 or 443 means the default 443.
	// Non-443 ports rely on a host iptables REDIRECT onto 443 so nginx stays unchanged.
	TLSPort   int                  `json:"tls_port,omitempty"`
	Transport *transport.Transport `json:"transport,omitempty"`
}

// AmneziaWGPort resolves the UDP listen port: the stored awg_port or the default.
func (s Settings) AmneziaWGPort() int {
	if s.AWGPort > 0 {
		return s.AWGPort
	}
	return DefaultAmneziaWGPort
}

// ExternalTLSPort resolves the external TCP port for TLS transports, subscriptions, DoH, and Telegram links.
func (s Settings) ExternalTLSPort() int {
	if s.TLSPort > 0 {
		return s.TLSPort
	}
	return DefaultTLSPort
}

// WebProxyEnabled reports whether the Telegram Web Proxy bridge (tproxy-server) is enabled.
func (s Settings) WebProxyEnabled() bool {
	return !s.WebProxyDisabled
}

// DoHEnabled reports whether CoreDNS and the nginx private DoH endpoint are active.
func (s Settings) DoHEnabled() bool {
	return !s.DoHDisabled
}

// CoreDNSUpstreams returns configured CoreDNS upstreams or the built-in DoT defaults.
func (s Settings) CoreDNSUpstreams() []string {
	if len(s.DNSUpstreams) > 0 {
		return s.DNSUpstreams
	}
	return DefaultCoreDNSUpstreams
}

// AmneziaWGDNS returns configured AmneziaWG client DNS servers or the built-in defaults.
func (s Settings) AmneziaWGDNS() []string {
	if len(s.AWGDNS) > 0 {
		return s.AWGDNS
	}
	return DefaultAWGDNS
}

// WebProxyCascaded reports whether tproxy-server forwards MTProto streams through sing-box upstream instead of a local mtproto-proxy.
func (s Settings) WebProxyCascaded() bool {
	return s.WebProxyEnabled() && s.TelegramRoute && s.Upstream != ""
}

// LocalMTProtoEnabled reports whether the local mtproto-proxy daemon should run.
// Exit nodes with WebProxyExtraSecrets keep mtproto-proxy running even when tproxy-server (WebProxy) is off.
func (s Settings) LocalMTProtoEnabled() bool {
	return !s.WebProxyCascaded() && (s.WebProxyEnabled() || len(s.WebProxyExtraSecrets) > 0)
}

// AWGObfsParams returns the node's stored AmneziaWG obfuscation parameters or the package defaults.
func (s Settings) AWGObfsParams() AWGObfs {
	if s.AmneziaWGObfs != nil && s.AmneziaWGObfs.H1 > 0 {
		return *s.AmneziaWGObfs
	}
	return AWGObfs{
		Jc: AmneziaWGJc, Jmin: AmneziaWGJmin, Jmax: AmneziaWGJmax,
		S1: AmneziaWGS1, S2: AmneziaWGS2, S3: AmneziaWGS3, S4: AmneziaWGS4,
		H1: AmneziaWGH1, H2: AmneziaWGH2, H3: AmneziaWGH3, H4: AmneziaWGH4,
	}
}

// WebProxyBackend returns the loopback host:port tproxy-server dials for MTProto.
func (s Settings) WebProxyBackend() string {
	port := Ports.MTProtoBridge
	if s.WebProxyCascaded() {
		port = Ports.MTProtoCascade
	}
	return net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
}

// CleanWebProxySecrets validates and deduplicates 16-byte (32 hex char) MTProto secrets; mtproto-proxy accepts at most 16 total (1 own + 15 extra).
func CleanWebProxySecrets(raw []string) ([]string, error) {
	out := make([]string, 0, len(raw))
	for _, s := range raw {
		s = strings.ToLower(strings.TrimSpace(s))
		if s == "" {
			continue
		}
		b, err := hex.DecodeString(s)
		if err != nil || len(b) != 16 {
			return nil, fmt.Errorf("secret %q must be 32 hex characters (16 bytes)", s)
		}
		if !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	if len(out) > 15 {
		return nil, fmt.Errorf("at most 15 extra secrets are supported (mtproto-proxy limit is 16 including the node's own)")
	}
	return out, nil
}

// MTProtoFakeTLSSecret encodes the ee tag, 16-byte raw secret, and impersonated domain hex.
func MTProtoFakeTLSSecret(raw, tlsDomain string) string {
	return "ee" + raw + hex.EncodeToString([]byte(tlsDomain))
}

// HTTPSHost returns Domain or Domain:port when a non-default external TLS port is set.
func (s Settings) HTTPSHost() string {
	if p := s.ExternalTLSPort(); p != DefaultTLSPort {
		return fmt.Sprintf("%s:%d", s.Domain, p)
	}
	return s.Domain
}

// ValidateTLSPort validates an external TCP TLS port; 443 is the default, and ports owned by SSH/ACME/MTProto are rejected.
func ValidateTLSPort(port int) error {
	if port < 1 || port > 65535 {
		return fmt.Errorf("port must be 1..65535")
	}
	for _, taken := range []int{22, 80, 2398, 2399} {
		if port == taken {
			return fmt.Errorf("port %d is reserved on the node", port)
		}
	}
	return nil
}

// ValidateAWGPortForHop validates an AmneziaWG UDP listen port against reserved node ports and the active Hysteria2 hop range.
func ValidateAWGPortForHop(port int, hopRange string) error {
	if port < 1 || port > 65535 {
		return fmt.Errorf("port must be 1..65535")
	}
	for _, taken := range []int{80, 443, 2398, 2399} {
		if port == taken {
			return fmt.Errorf("port %d is already owned by the node", port)
		}
	}
	if strings.TrimSpace(hopRange) == "" {
		hopRange = Hysteria2HopPortsDefault
	}
	if from, to, err := parsePortRange(hopRange); err == nil && port >= from && port <= to {
		return fmt.Errorf("port %d falls into the Hysteria2 hop range %d:%d, whose DNAT sends it to UDP 443", port, from, to)
	}
	return nil
}

// ParseAndValidateHopPorts validates a Hysteria2 port-hopping range in "from:to" form and rejects overlaps with reserved node ports or awgPort.
func ParseAndValidateHopPorts(raw string, awgPort int) (string, error) {
	from, to, err := parsePortRange(raw)
	if err != nil {
		return "", err
	}
	if from < 1024 || to > 65535 || from >= to {
		return "", fmt.Errorf("hop range must satisfy 1024 <= from < to <= 65535")
	}
	for _, taken := range []int{2398, 2399} {
		if taken >= from && taken <= to {
			return "", fmt.Errorf("hop range %d:%d overlaps reserved node port %d", from, to, taken)
		}
	}
	if awgPort <= 0 {
		awgPort = DefaultAmneziaWGPort
	}
	if awgPort >= from && awgPort <= to {
		return "", fmt.Errorf("hop range %d:%d overlaps AmneziaWG port %d", from, to, awgPort)
	}
	return fmt.Sprintf("%d:%d", from, to), nil
}

// FormatHopPortsForURI converts a colon hop range ("20000:30000") to URI dash form ("20000-30000").
func FormatHopPortsForURI(hopRange string) string {
	return strings.ReplaceAll(strings.TrimSpace(hopRange), ":", "-")
}

func parsePortRange(raw string) (int, int, error) {
	parts := strings.Split(strings.TrimSpace(raw), ":")
	if len(parts) != 2 {
		return 0, 0, fmt.Errorf("hop range must be in from:to form (e.g. %s)", Hysteria2HopPortsDefault)
	}
	from, err := strconv.Atoi(strings.TrimSpace(parts[0]))
	if err != nil {
		return 0, 0, fmt.Errorf("invalid range start port: %w", err)
	}
	to, err := strconv.Atoi(strings.TrimSpace(parts[1]))
	if err != nil {
		return 0, 0, fmt.Errorf("invalid range end port: %w", err)
	}
	return from, to, nil
}

const (
	DefaultDomain = "node.example.com"
	DefaultSNI    = "www.samsung.com"
	// DefaultTLSPort is the standard HTTPS/TLS entrypoint on TCP 443.
	DefaultTLSPort = 443
	// Hysteria2 owns UDP 443 (the splitter is TCP-only); 8443 stays loopback.
	Hysteria2Port = "443"
	// Hysteria2HopPortsDefault: the DNAT range install.sh sets up on the host.
	Hysteria2HopPortsDefault  = "20000:30000"
	DefaultHysteria2Bandwidth = "500"
	DefaultTelegramProxyPort  = "8080"
	DefaultFingerprint        = "firefox"
	XHTTPMode                 = "packet-up"
	XHTTPPaddingBytes         = "137-943"

	// DefaultAmneziaWGPort owns plain UDP when awg_port is unset: outside the Hysteria2 hop range and clear of 80/443/2398.
	DefaultAmneziaWGPort = 45820
	AmneziaWGServerAddr  = "10.8.0.1/24"
	AmneziaWGMTU         = 1280
	// AmneziaWG 3.1 default obfuscation fallback; new nodes generate per-node randomized AWGObfs in SQLite.
	// Padding capped at 0-32 so 1280 MTU + WG/IPv6 + S4 + padding stays under 1424 bytes (no Ethernet/PPPoE/LTE fragmentation).
	AmneziaWGPadding = "0-32"
	AmneziaWGS1      = 56
	AmneziaWGS2      = 48
	AmneziaWGS3      = 32
	AmneziaWGS4      = 24
	AmneziaWGH1      = 1
	AmneziaWGH2      = 2
	AmneziaWGH3      = 3
	AmneziaWGH4      = 4
	AmneziaWGJc      = 4
	AmneziaWGJmin    = 40
	AmneziaWGJmax    = 70
)

// AWGObfs holds per-node randomized AmneziaWG obfuscation parameters.
type AWGObfs struct {
	Jc   int `json:"jc"`
	Jmin int `json:"jmin"`
	Jmax int `json:"jmax"`
	S1   int `json:"s1"`
	S2   int `json:"s2"`
	S3   int `json:"s3"`
	S4   int `json:"s4"`
	H1   int `json:"h1"`
	H2   int `json:"h2"`
	H3   int `json:"h3"`
	H4   int `json:"h4"`
}

// WARPAccount is a registered Cloudflare WARP device: the WireGuard keys and tunnel addresses.
type WARPAccount struct {
	PrivateKey    string   `json:"private_key"`
	PeerPublicKey string   `json:"peer_public_key"`
	Address       []string `json:"address"`
}
