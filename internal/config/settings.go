package config

import (
	"cmp"
	"encoding/json"
	"fmt"
	"net/netip"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/rawizhere/uncut-core/internal/transport"
)

// Persisted SQLite setting keys.
const (
	KeyDomain               = "domain"
	KeyServerIP             = "server_ip"
	KeyTag                  = "tag"
	KeyEmail                = "email"
	KeyProtocols            = "protocols"
	KeyProtocolsExplicit    = "protocols_explicit"
	KeyRealityPrivateKey    = "reality_private_key"
	KeyRealityPublicKey     = "reality_public_key"
	KeyRealityShortID       = "reality_short_id"
	KeyHysteria2Obfs        = "hysteria2_obfs"
	KeyHysteria2HopPorts    = "hysteria2_hop_ports"
	KeyHysteria2UpMbps      = "hysteria2_up_mbps"
	KeyHysteria2DownMbps    = "hysteria2_down_mbps"
	KeyFingerprint          = "fingerprint"
	KeyMTProtoRawSecret     = "mtproto_raw_secret"
	KeyMTProtoTLSDomain     = "mtproto_tls_domain"
	KeyWebProxySecret       = "webproxy_secret"
	KeyWebProxyDisabled     = "webproxy_disabled"
	KeyWebProxyExtraSecrets = "webproxy_extra_secrets"
	KeyDoHDisabled          = "doh_disabled"
	KeyDNSUpstreams         = "dns_upstreams"
	KeyAWGDNS               = "awg_dns"
	KeyTelegramRoute        = "telegram_route"
	KeyUpstream             = "upstream"
	KeyEgress               = "egress"
	KeyAWGPrivateKey        = "awg_private_key"
	KeyAWGPublicKey         = "awg_public_key"
	KeyAWGHeaderKey         = "awg_header_protection_key"
	KeyAWGObfs              = "awg_obfs"
	KeyAWGPort              = "awg_port"
	KeyTLSPort              = "tls_port"
	KeyTransport            = "transport"
)

// ParseBool decodes stored boolean flags, accepting both "1" and legacy "true".
func ParseBool(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "1", "true":
		return true
	default:
		return false
	}
}

// FormatBool encodes boolean settings in canonical form ("1" or "").
func FormatBool(v bool) string {
	if v {
		return "1"
	}
	return ""
}

// SplitList parses a comma-separated setting into trimmed non-empty elements.
func SplitList(value string) []string {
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

// ParseSettings decodes persisted SQLite key-value settings without reading environment variables.
func ParseSettings(values map[string]string, logLevel string) (Settings, error) {
	settings := Settings{
		Protocols:            SplitList(values[KeyProtocols]),
		Domain:               values[KeyDomain],
		IP:                   values[KeyServerIP],
		Tag:                  values[KeyTag],
		Email:                values[KeyEmail],
		RealityPrivKey:       values[KeyRealityPrivateKey],
		RealityPubKey:        values[KeyRealityPublicKey],
		RealityShortID:       values[KeyRealityShortID],
		Hysteria2Obfs:        values[KeyHysteria2Obfs],
		Hysteria2HopPorts:    values[KeyHysteria2HopPorts],
		Hysteria2UpMbps:      values[KeyHysteria2UpMbps],
		Hysteria2DownMbps:    values[KeyHysteria2DownMbps],
		Fingerprint:          cmp.Or(values[KeyFingerprint], DefaultFingerprint),
		MTProtoRawSecret:     values[KeyMTProtoRawSecret],
		WebProxySecret:       values[KeyWebProxySecret],
		WebProxyDisabled:     ParseBool(values[KeyWebProxyDisabled]),
		DoHDisabled:          ParseBool(values[KeyDoHDisabled]),
		DNSUpstreams:         SplitList(values[KeyDNSUpstreams]),
		AWGDNS:               SplitList(values[KeyAWGDNS]),
		WebProxyExtraSecrets: SplitList(values[KeyWebProxyExtraSecrets]),
		TelegramRoute:        ParseBool(values[KeyTelegramRoute]),
		Upstream:             values[KeyUpstream],
		Egress:               values[KeyEgress],
		MTProtoTLSDomain:     values[KeyMTProtoTLSDomain],
		AmneziaWGPrivKey:     values[KeyAWGPrivateKey],
		AmneziaWGPubKey:      values[KeyAWGPublicKey],
		AmneziaWGHeaderKey:   values[KeyAWGHeaderKey],
		LogLevel:             cmp.Or(strings.TrimSpace(logLevel), "warn"),
	}
	if raw := strings.TrimSpace(values[KeyAWGObfs]); raw != "" {
		var obfs AWGObfs
		if err := json.Unmarshal([]byte(raw), &obfs); err != nil {
			return Settings{}, fmt.Errorf("parse %s: %w", KeyAWGObfs, err)
		}
		settings.AmneziaWGObfs = &obfs
	}
	if raw := strings.TrimSpace(values[KeyAWGPort]); raw != "" {
		p, err := strconv.Atoi(raw)
		if err != nil {
			return Settings{}, fmt.Errorf("parse %s: %w", KeyAWGPort, err)
		}
		settings.AWGPort = p
	}
	if raw := strings.TrimSpace(values[KeyTLSPort]); raw != "" {
		p, err := strconv.Atoi(raw)
		if err != nil {
			return Settings{}, fmt.Errorf("parse %s: %w", KeyTLSPort, err)
		}
		settings.TLSPort = p
	}

	if err := json.Unmarshal([]byte(values[KeyTransport]), &settings.Transport); err != nil {
		return Settings{}, fmt.Errorf("parse transport: %w", err)
	}
	if settings.Transport == nil {
		return Settings{}, fmt.Errorf("missing transport")
	}
	settings.RealityServerName = cmp.Or(settings.Transport.RealityServerName, settings.Domain)
	if settings.Domain == "" {
		return Settings{}, fmt.Errorf("domain is not configured")
	}
	return settings, nil
}

// ValidateDNSUpstreams trims and validates CoreDNS forward upstream tokens against Corefile injection.
func ValidateDNSUpstreams(raw []string) ([]string, error) {
	out := make([]string, 0, len(raw))
	for _, item := range raw {
		u := strings.TrimSpace(item)
		if u == "" || strings.ContainsAny(u, " \t\r\n{}#\",;") {
			return nil, fmt.Errorf("invalid CoreDNS upstream %q", u)
		}
		out = append(out, u)
	}
	return out, nil
}

// ValidateAWGDNS trims and validates AmneziaWG client DNS IP addresses.
func ValidateAWGDNS(raw []string) ([]string, error) {
	out := make([]string, 0, len(raw))
	for _, item := range raw {
		ip := strings.TrimSpace(item)
		if _, err := netip.ParseAddr(ip); err != nil {
			return nil, fmt.Errorf("invalid AWG DNS IP %q: %w", ip, err)
		}
		out = append(out, ip)
	}
	return out, nil
}

// ValidateObfsPassword checks that a Hysteria2 salamander obfs password is printable ASCII without spaces.
func ValidateObfsPassword(password string) error {
	if strings.ContainsFunc(password, func(r rune) bool { return r < 0x21 || r > 0x7e }) {
		return fmt.Errorf("obfs password must be printable ASCII without spaces")
	}
	if len(password) > 128 {
		return fmt.Errorf("obfs password is too long, 128 characters at most")
	}
	return nil
}

// ValidateHostname checks that host is a strict multi-label DNS hostname safe for configs.
func ValidateHostname(host string) error {
	return transport.ValidateHostname(host)
}

// ValidateSNIPair ensures Reality SNI and MTProto FakeTLS domain do not collide with nodeDomain or each other.
func ValidateSNIPair(nodeDomain, realitySNI, mtprotoTLSDomain string) error {
	nd := strings.ToLower(strings.TrimSpace(nodeDomain))
	rs := strings.ToLower(strings.TrimSpace(realitySNI))
	mt := strings.ToLower(strings.TrimSpace(mtprotoTLSDomain))
	if rs != "" && nd != "" && rs == nd {
		return fmt.Errorf("reality SNI must not equal the node domain %q", nodeDomain)
	}
	if mt == "" {
		return nil
	}
	if nd != "" && mt == nd {
		return fmt.Errorf("tls domain must not equal the node domain %q", nodeDomain)
	}
	if rs != "" && mt == rs {
		return fmt.Errorf("mtproto tls domain %q collides with reality SNI: one SNI can hold only one map key", mtprotoTLSDomain)
	}
	return nil
}

// CertPaths returns the certificate and private key paths for domain under installDir.
func CertPaths(installDir, domain string) (certPath, keyPath string) {
	base := filepath.Join(installDir, "certs", "certificates", domain)
	return base + ".crt", base + ".key"
}

// HostApplyCommand formats the deployments/host.sh invocation carrying every non-default port setting.
func HostApplyCommand(s Settings) string {
	var env []string
	if hop := strings.TrimSpace(s.Hysteria2HopPorts); hop != "" && hop != Hysteria2HopPortsDefault {
		env = append(env, "HOP="+hop)
	}
	if awg := s.AmneziaWGPort(); awg != DefaultAmneziaWGPort {
		env = append(env, fmt.Sprintf("AWGPORT=%d", awg))
	}
	if tlsPort := s.ExternalTLSPort(); tlsPort != DefaultTLSPort {
		env = append(env, fmt.Sprintf("TLSPORT=%d", tlsPort))
	}
	if len(env) == 0 {
		return "deployments/host.sh"
	}
	return strings.Join(env, " ") + " deployments/host.sh"
}
