package singbox

import (
	"cmp"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"maps"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/rawizhere/uncut-core/internal/config"
	"github.com/rawizhere/uncut-core/internal/links"
)

func GenerateConfig(settings config.Settings, clients []config.Client) ([]byte, error) {
	inbounds := make([]map[string]any, 0)
	protos := config.ResolveProtocols(settings.Protocols)

	for _, proto := range protos {
		inbound, err := generateInbound(proto, settings, clients)
		if err != nil {
			return nil, fmt.Errorf("generate inbound for %s: %w", proto, err)
		}
		if inbound != nil {
			inbounds = append(inbounds, inbound)
		}
	}
	if settings.MTProtoTLSDomain != "" && settings.MTProtoRawSecret != "" {
		inbounds = append(inbounds, mtproxyInbound(settings))
	}
	if settings.WebProxyCascaded() {
		inbounds = append(inbounds, map[string]any{
			"type":             "direct",
			"tag":              "webproxy-cascade",
			"listen":           "127.0.0.1",
			"listen_port":      config.Ports.MTProtoCascade,
			"override_address": "127.0.0.1",
			"override_port":    config.Ports.MTProtoBridge,
		})
	}

	out := map[string]any{
		"log":       map[string]any{"level": cmp.Or(settings.LogLevel, "warn"), "timestamp": true},
		"inbounds":  inbounds,
		"outbounds": []map[string]any{{"type": "direct", "tag": "direct"}},
	}
	exit := "direct"
	if settings.Upstream != "" {
		ups, err := upstreamOutbounds(settings.Upstream)
		if err != nil {
			return nil, err
		}
		// First outbound is sing-box's default route, so every inbound leaves through the upstream.
		out["outbounds"] = append(ups, map[string]any{"type": "direct", "tag": "direct"})
		exit = "upstream"
		out["route"] = ruBypassRoute(exit, settings.TelegramRoute, settings.WebProxyCascaded())
		withRuleSets(out, settings, exit)
	}
	var endpoints []map[string]any
	if settings.Upstream == "" && settings.Egress != "" {
		warp, err := warpEndpoint(settings.Egress)
		if err != nil {
			return nil, err
		}
		endpoints = append(endpoints, warp)
		exit = "warp"
	}
	awg := slices.Contains(protos, string(config.ProtoAmneziaWG))
	if awg {
		endpoints = append(endpoints, amneziaWGEndpoint(settings, clients))
	}
	if len(endpoints) > 0 {
		out["endpoints"] = endpoints
	}
	if exit == "warp" {
		out["route"] = warpRoute(settings.TelegramRoute, clients)
		withRuleSets(out, settings, exit)
	}
	if exit != "direct" {
		out["inbounds"] = append(inbounds, map[string]any{
			"type": "socks", "tag": "egress-probe", "listen": "127.0.0.1", "listen_port": config.Ports.EgressProbe,
		})
		route := out["route"].(map[string]any)
		route["rules"] = append([]map[string]any{{"inbound": "egress-probe", "outbound": exit}}, route["rules"].([]map[string]any)...)
	} else if settings.Upstream == "" && awg {
		out["route"] = map[string]any{"rules": []map[string]string{{"inbound": "amneziawg-in", "outbound": exit}}}
	}

	return json.MarshalIndent(out, "", "  ")
}

// warpEndpoint renders the stored WARP account as the wireguard endpoint client traffic exits through.
func warpEndpoint(setting string) (map[string]any, error) {
	var a config.WARPAccount
	if err := json.Unmarshal([]byte(setting), &a); err != nil {
		return nil, fmt.Errorf("parse egress: %w", err)
	}
	return map[string]any{
		"type":        "wireguard",
		"tag":         "warp",
		"mtu":         1400,
		"address":     a.Address,
		"private_key": a.PrivateKey,
		"peers": []map[string]any{{
			// engage.cloudflareclient.com; an IP spares sing-box a domain resolver for the endpoint.
			"address":                       "162.159.192.1",
			"port":                          2408,
			"public_key":                    a.PeerPublicKey,
			"allowed_ips":                   []string{"0.0.0.0/0", "::/0"},
			"persistent_keepalive_interval": 25,
		}},
	}, nil
}

// realityHandshake routes the reality fallback: a foreign SNI borrows the real site; the node's own SNI must not re-enter the 443 split and lands on the non-proxy_protocol https fallback listener, which serves the same stock 404.
func realityHandshake(sni, domain string) map[string]any {
	if sni == domain {
		return map[string]any{"server": "127.0.0.1", "server_port": config.Ports.HTTPSFallback}
	}
	return map[string]any{"server": sni, "server_port": 443}
}

// amneziaWGEndpoint renders the AmneziaWG tunnel as a wireguard endpoint whose peers are the clients with the protocol on.
func amneziaWGEndpoint(settings config.Settings, clients []config.Client) map[string]any {
	peers := make([]map[string]any, 0)
	for _, c := range clients {
		if c.UUID == "" || c.AWG == nil || c.AWG.PubKey == "" || c.AWG.IP == "" {
			continue
		}
		if !slices.Contains(config.EffectiveProtocols(c, settings.Protocols), string(config.ProtoAmneziaWG)) {
			continue
		}
		peers = append(peers, map[string]any{
			"public_key":     c.AWG.PubKey,
			"allowed_ips":    []string{c.AWG.IP},
			"pre_shared_key": c.AWG.PSK,
		})
	}

	obfs := settings.AWGObfsParams()
	return map[string]any{
		"type":        "wireguard",
		"tag":         "amneziawg-in",
		"listen_port": settings.AmneziaWGPort(),
		"address":     []string{config.AmneziaWGServerAddr},
		"mtu":         config.AmneziaWGMTU,
		"private_key": settings.AmneziaWGPrivKey,
		"peers":       peers,
		"amnezia": map[string]any{
			"header_protection_key":    settings.AmneziaWGHeaderKey,
			"content_padding_addition": config.AmneziaWGPadding,
			"jc":                       obfs.Jc,
			"jmin":                     obfs.Jmin,
			"jmax":                     obfs.Jmax,
			"s1":                       obfs.S1,
			"s2":                       obfs.S2,
			"s3":                       obfs.S3,
			"s4":                       obfs.S4,
			"h1":                       obfs.H1,
			"h2":                       obfs.H2,
			"h3":                       obfs.H3,
			"h4":                       obfs.H4,
		},
	}
}

// allowedUsers renders every client whose effective set holds proto, matching the rule subscription links follow.
func allowedUsers(clients []config.Client, server []string, proto string, user func(config.Client) map[string]string) []map[string]string {
	out := make([]map[string]string, 0)
	for _, c := range clients {
		if c.UUID != "" && slices.Contains(config.EffectiveProtocols(c, server), proto) {
			out = append(out, user(c))
		}
	}
	return out
}

func vlessUser(c config.Client) map[string]string {
	return map[string]string{"name": c.Name, "uuid": c.UUID}
}

// mtproxyInbound is the FakeTLS branch behind the SNI map; mtg parses the same ee-secret the client link carries, so issued links stay valid.
func mtproxyInbound(settings config.Settings) map[string]any {
	return map[string]any{
		"type":        "mtproxy",
		"tag":         "mtproxy-faketls",
		"listen":      "127.0.0.1",
		"listen_port": config.Ports.MTProtoTLS,
		"users": []map[string]string{{
			"name":   "default",
			"secret": links.MTProtoFakeTLSSecret(settings.MTProtoRawSecret, settings.MTProtoTLSDomain),
		}},
		// Probes without the secret are relayed to the mask domain's real 443.
		"domain_fronting_port":     443,
		"auto_update":              true,
		"tolerate_time_skewness":   "3s",
		"throttle_max_connections": 1024,
	}
}

func generateInbound(proto string, settings config.Settings, clients []config.Client) (map[string]any, error) {

	installDir := settings.InstallDir
	if installDir == "" {
		installDir = "/opt/sing-box"
	}

	switch proto {
	case string(config.ProtoVLESSWS):
		users := allowedUsers(clients, settings.Protocols, proto, vlessUser)
		return map[string]any{
			"type":        "vless",
			"tag":         "vless-ws",
			"listen":      "127.0.0.1",
			"listen_port": config.Ports.WS,
			"users":       users,
			"transport": map[string]any{
				"type":                   "ws",
				"path":                   settings.Transport.WSPath(),
				"max_early_data":         2048,
				"early_data_header_name": "Sec-WebSocket-Protocol",
			},
		}, nil

	case string(config.ProtoXHTTPStealth):
		users := allowedUsers(clients, settings.Protocols, proto, vlessUser)
		return map[string]any{
			"type":        "vless",
			"tag":         "xhttp-stealth",
			"listen":      "127.0.0.1",
			"listen_port": config.Ports.XHTTP,
			"users":       users,
			"transport": map[string]any{
				"type": "xhttp",
				"path": settings.Transport.XHTTPPath(),
				// packet-up survives the nginx hop; stream-up stalls behind an h1 proxy.
				"mode":                    "packet-up",
				"x_padding_bytes":         "137-943",
				"no_sse_header":           true,
				"sc_max_each_post_bytes":  1000000,
				"sc_max_buffered_posts":   30,
				"trusted_x_forwarded_for": []string{"X-Forwarded-For"},
			},
		}, nil

	case string(config.ProtoVLESSHTTPUpgrade):
		users := allowedUsers(clients, settings.Protocols, proto, vlessUser)
		return map[string]any{
			"type":        "vless",
			"tag":         "vless-httpupgrade",
			"listen":      "127.0.0.1",
			"listen_port": config.Ports.Upgrade,
			"users":       users,
			"transport": map[string]any{
				"type": "httpupgrade",
				"path": settings.Transport.UpgradePath(),
				"host": settings.Domain,
			},
		}, nil

	case string(config.ProtoVLESSGRPC):
		users := allowedUsers(clients, settings.Protocols, proto, vlessUser)
		return map[string]any{
			"type":        "vless",
			"tag":         "vless-grpc",
			"listen":      "127.0.0.1",
			"listen_port": config.Ports.GRPC,
			"users":       users,
			"transport": map[string]any{
				"type":         "grpc",
				"service_name": settings.Transport.GRPCService(),
			},
		}, nil

	case string(config.ProtoVLESSReality):
		users := allowedUsers(clients, settings.Protocols, proto, func(c config.Client) map[string]string {
			return map[string]string{"name": c.Name, "uuid": c.UUID, "flow": "xtls-rprx-vision"}
		})
		// Client SNI = handshake target: nginx hands over the hello (ssl_preread).
		sni := settings.RealityServerName

		shortIDs := []string{}
		if settings.RealityShortID != "" {
			shortIDs = append(shortIDs, settings.RealityShortID)
		}

		return map[string]any{
			"type": "vless",
			"tag":  "vless-reality",
			// Loopback only: the stream splitter in nginx is the only client.
			"listen":      "127.0.0.1",
			"listen_port": config.Ports.Reality,
			"users":       users,
			"tls": map[string]any{
				"enabled":     true,
				"server_name": sni,
				"reality": map[string]any{
					"enabled":             true,
					"handshake":           realityHandshake(sni, settings.Domain),
					"private_key":         settings.RealityPrivKey,
					"short_id":            shortIDs,
					"max_time_difference": "1m",
				},
			},
		}, nil

	case string(config.ProtoHysteria2):
		users := allowedUsers(clients, settings.Protocols, proto, func(c config.Client) map[string]string {
			return map[string]string{"name": c.Name, "password": cmp.Or(c.Password, c.UUID)}
		})
		domain := settings.Domain
		certPath := filepath.Join(installDir, "certs", "certificates", domain+".crt")
		keyPath := filepath.Join(installDir, "certs", "certificates", domain+".key")
		// sing-box refuses to start on a missing cert file and takes reality down with it; the inbound appears with the first certificate, as nginx's ssl server does.
		for _, p := range []string{certPath, keyPath} {
			if _, err := os.Stat(p); err != nil {
				return nil, nil
			}
		}

		// sing-box requires a tls block even though the transport is QUIC; the LE cert keeps client verification honest.
		inbound := map[string]any{
			"type":        "hysteria2",
			"tag":         "hysteria2",
			"listen":      "::",
			"listen_port": 443,
			"users":       users,
			"tls": map[string]any{
				"enabled":          true,
				"certificate_path": certPath,
				"key_path":         keyPath,
			},
		}
		// Brutal runs only for clients that send their own rate, capped at the server values; everyone else gets BBR, and aggressive keeps more in flight on high-RTT links.
		inbound["bbr_profile"] = "aggressive"
		for key, raw := range map[string]string{"up_mbps": settings.Hysteria2UpMbps, "down_mbps": settings.Hysteria2DownMbps} {
			n, err := strconv.Atoi(strings.TrimSpace(raw))
			if err == nil && n > 0 {
				inbound[key] = n
			}
		}
		if settings.Hysteria2Obfs != "" {
			inbound["obfs"] = map[string]any{"type": "salamander", "password": settings.Hysteria2Obfs}
		} else {
			// Masquerade answers unauthenticated h3 probes with the same stock 404 as TCP; salamander hides the HTTP layer, so the two never render together.
			inbound["masquerade"] = map[string]any{"type": "proxy", "url": fmt.Sprintf("http://127.0.0.1:%d", config.Ports.H3Masq)}
		}
		return inbound, nil
	}

	return nil, nil
}

// UpstreamOutbound turns an hy2:// or vless:// link from a node's subscription into a cascade outbound.
func UpstreamOutbound(link string) (map[string]any, error) {
	u, err := url.Parse(strings.TrimSpace(link))
	if err != nil {
		return nil, fmt.Errorf("parse upstream link: %w", err)
	}
	switch u.Scheme {
	case "hy2", "hysteria2":
		return hysteria2Upstream(u)
	case "vless":
		return vlessUpstream(u)
	}
	return nil, fmt.Errorf("upstream must be an hy2:// or vless:// link, got %q", u.Scheme)
}

func hysteria2Upstream(u *url.URL) (map[string]any, error) {
	pass := u.User.Username()
	port, err := strconv.Atoi(cmp.Or(u.Port(), "443"))
	if u.Hostname() == "" || pass == "" || err != nil {
		return nil, fmt.Errorf("upstream link needs password@host[:port]")
	}
	q := u.Query()
	out := map[string]any{
		"type":        "hysteria2",
		"tag":         "upstream",
		"server":      u.Hostname(),
		"server_port": port,
		"password":    pass,
		"tls":         map[string]any{"enabled": true, "server_name": cmp.Or(q.Get("sni"), u.Hostname())},
	}
	if mport := q.Get("mport"); mport != "" {
		out["server_ports"] = []string{strings.ReplaceAll(mport, "-", ":")}
	}
	if q.Get("obfs") == "salamander" {
		out["obfs"] = map[string]any{"type": "salamander", "password": q.Get("obfs-password")}
	}
	return out, nil
}

// vlessUpstream reads the vless:// links this project issues: Reality over tcp, or TLS over xhttp, ws, httpupgrade or grpc.
func vlessUpstream(u *url.URL) (map[string]any, error) {
	uuid := u.User.Username()
	port, err := strconv.Atoi(cmp.Or(u.Port(), "443"))
	if u.Hostname() == "" || uuid == "" || err != nil {
		return nil, fmt.Errorf("upstream link needs uuid@host[:port]")
	}
	q := u.Query()
	out := map[string]any{
		"type":        "vless",
		"tag":         "upstream",
		"server":      u.Hostname(),
		"server_port": port,
		"uuid":        uuid,
	}
	if flow := q.Get("flow"); flow != "" {
		out["flow"] = flow
	}
	utls := map[string]any{"enabled": true, "fingerprint": cmp.Or(q.Get("fp"), config.DefaultFingerprint)}
	switch q.Get("security") {
	case "reality":
		out["tls"] = map[string]any{"enabled": true, "server_name": q.Get("sni"), "utls": utls,
			"reality": map[string]any{"enabled": true, "public_key": q.Get("pbk"), "short_id": q.Get("sid")}}
	case "tls":
		out["tls"] = map[string]any{"enabled": true, "server_name": cmp.Or(q.Get("sni"), q.Get("host"), u.Hostname()), "utls": utls}
	default:
		return nil, fmt.Errorf("upstream vless link needs security=reality or tls")
	}
	switch q.Get("type") {
	case "", "tcp":
	case "xhttp":
		tr := map[string]any{
			"type":            "xhttp",
			"path":            q.Get("path"),
			"host":            q.Get("host"),
			"mode":            cmp.Or(q.Get("mode"), "packet-up"),
			"x_padding_bytes": "137-943",
		}
		if rawExtra := q.Get("extra"); rawExtra != "" {
			if decoded, err := base64.RawURLEncoding.DecodeString(rawExtra); err == nil {
				var extra struct {
					XPaddingBytes string         `json:"xPaddingBytes"`
					XMux          map[string]any `json:"xmux"`
				}
				if json.Unmarshal(decoded, &extra) == nil {
					if extra.XPaddingBytes != "" {
						tr["x_padding_bytes"] = extra.XPaddingBytes
					}
					if len(extra.XMux) > 0 {
						xmux := map[string]any{}
						if v, ok := extra.XMux["maxConcurrency"]; ok {
							xmux["max_concurrency"] = v
						}
						if v, ok := extra.XMux["hMaxReusableSecs"]; ok {
							xmux["h_max_reusable_secs"] = v
						}
						if len(xmux) > 0 {
							tr["xmux"] = xmux
						}
					}
				}
			}
		}
		out["transport"] = tr
	case "ws":
		out["transport"] = map[string]any{"type": "ws", "path": q.Get("path"), "headers": map[string]any{"Host": cmp.Or(q.Get("host"), u.Hostname())}}
	case "httpupgrade":
		out["transport"] = map[string]any{"type": "httpupgrade", "path": q.Get("path"), "host": q.Get("host")}
	case "grpc":
		out["transport"] = map[string]any{"type": "grpc", "service_name": q.Get("serviceName")}
	default:
		return nil, fmt.Errorf("upstream vless transport %q is not supported", q.Get("type"))
	}
	return out, nil
}

// UpstreamLinks splits the stored upstream setting: one hy2:// or vless:// link per line, highest priority first.
func UpstreamLinks(setting string) []string {
	var links []string
	for _, l := range strings.Split(setting, "\n") {
		if l = strings.TrimSpace(l); l != "" {
			links = append(links, l)
		}
	}
	return links
}

// upstreamOutbounds puts every upstream link behind one urltest group so dead or slow exits drop out within 2 minutes.
func upstreamOutbounds(setting string) ([]map[string]any, error) {
	group := map[string]any{
		"type":      "urltest",
		"tag":       "upstream",
		"url":       "https://www.gstatic.com/generate_204",
		"interval":  "2m",
		"tolerance": 100,
	}
	out := []map[string]any{group}
	var tags []string
	for i, link := range UpstreamLinks(setting) {
		up, err := UpstreamOutbound(link)
		if err != nil {
			return nil, err
		}
		up["tag"] = fmt.Sprintf("upstream-%d", i+1)
		members := []map[string]any{up}
		domain := net.ParseIP(up["server"].(string)) == nil
		if domain && up["type"] == "vless" {
			// TCP falls back across address families by itself, so one member covers both.
			up["domain_resolver"] = map[string]any{"server": "local"}
		} else if domain {
			members = nil
			for _, fam := range []string{"6", "4"} {
				m := maps.Clone(up)
				m["tag"] = up["tag"].(string) + "-v" + fam
				m["domain_resolver"] = map[string]any{"server": "local", "strategy": "ipv" + fam + "_only"}
				members = append(members, m)
			}
		}
		for _, m := range members {
			tags = append(tags, m["tag"].(string))
		}
		out = append(out, members...)
	}
	group["outbounds"] = tags
	return out, nil
}

// RuleSetDir holds the copies of the rule sets baked into the image; the Dockerfile downloads them there.
const RuleSetDir = "/usr/share/uncut/rules"

// remoteRuleSet is a list sing-box fetches itself, direct, and refreshes daily. Without a cached copy a failed
// first download is fatal to sing-box, so the image's copy serves until the download works.
func remoteRuleSet(tag, url string) map[string]any {
	rs := map[string]any{"type": "remote", "tag": tag, "format": "binary", "url": url,
		"http_client": map[string]any{"detour": "direct"}, "update_interval": "24h"}
	if p := filepath.Join(RuleSetDir, tag+".srs"); fileExists(p) {
		rs["initial_path"] = p
	}
	return rs
}

func fileExists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}

const ruBlockedURL = "https://github.com/ushan0v/forkop-lists/releases/latest/download/ru-blocked-all.srs"

// withRuleSets adds DoH DNS (over upstream on entry nodes, direct encrypted DoH on exit nodes so WARP hiccups never break direct DNS) and cache.db across restarts.
func withRuleSets(out map[string]any, settings config.Settings, exit string) {
	dohDetour := "direct"
	if exit == "upstream" {
		dohDetour = "upstream"
	}
	dnsCfg := map[string]any{
		"servers": []map[string]any{
			{"type": "https", "tag": "doh", "server": "1.1.1.1", "detour": dohDetour},
			{"type": "local", "tag": "local"},
		},
		"final": "doh",
	}
	if exit == "upstream" {
		dnsCfg["rules"] = []map[string]any{
			{"domain_suffix": []string{"ru", "xn--p1ai", "su"}, "server": "local"},
			{"rule_set": "ru-only", "server": "local"},
		}
	}
	out["dns"] = dnsCfg
	out["experimental"] = map[string]any{"cache_file": map[string]any{
		"enabled": true, "path": filepath.Join(cmp.Or(settings.InstallDir, "/opt/sing-box"), "cache.db"),
	}}
}

// Official Telegram DC and server ranges from https://core.telegram.org/resources/cidr.txt.
var telegramCIDRs = []string{
	"91.105.192.0/23",
	"91.108.4.0/22",
	"91.108.8.0/22",
	"91.108.12.0/22",
	"91.108.16.0/22",
	"91.108.20.0/22",
	"91.108.56.0/22",
	"149.154.160.0/20",
	"185.76.151.0/24",
	"2001:67c:4e8::/48",
	"2001:b28:f23c::/48",
	"2001:b28:f23d::/48",
	"2001:b28:f23f::/48",
	"2a0a:f280::/32",
}

var telegramDomains = []string{
	"telegram.org",
	"t.me",
	"telegram.me",
	"tdesktop.com",
	"telegra.ph",
	"telesco.pe",
	"tg.dev",
	"cdn-telegram.org",
	"comments.app",
	"contest.com",
	"fragment.com",
	"graph.org",
	"quiz.directory",
	"stel.com",
}

// ipCheckDomains are external IP-echo services apps (Gosuslugi, MAX, anti-fraud SDKs) query to discover the client's exit IP.
// Pinning them to WARP before ru-blocked keeps AWS-hosted checkers (ipify, checkip.amazonaws.com) from falling through to direct and leaking the VPS's own address.
var ipCheckDomains = []string{
	"ipify.org",
	"checkip.amazonaws.com",
	"icanhazip.com",
	"ifconfig.me",
	"ifconfig.co",
	"ipinfo.io",
	"ident.me",
	"myip.com",
	"api.my-ip.io",
	"ip.sb",
	"eth0.me",
	"2ip.ru",
	"whatismyipaddress.com",
	"ip-api.com",
	"seeip.org",
}

// warpRoute sends sites blocked in Russia out direct: they are foreign and report nothing to RKN, and some refuse WARP.
// Everything else, torrents and IP-checkers included, leaves through WARP, so unknown hosts, IP-harvesting probes, and abuse complaints never see the node's own address.
// Clients with Egress == "direct" bypass WARP entirely (matched by auth_user on VLESS/Hysteria2 and source_ip_cidr on AmneziaWG).
// When telegramRoute is enabled, Telegram CIDRs/domains and cascaded webproxy traffic (127.0.0.1:2398) also bypass WARP.
func warpRoute(telegramRoute bool, clients []config.Client) map[string]any {
	rules := []map[string]any{
		{"action": "sniff"},
	}
	var directUsers, directAWGIPs []string
	for _, c := range clients {
		if c.Disabled || c.Egress != "direct" {
			continue
		}
		if c.Name != "" {
			directUsers = append(directUsers, c.Name)
		}
		if c.AWG != nil && c.AWG.IP != "" {
			directAWGIPs = append(directAWGIPs, c.AWG.IP)
		}
	}
	if len(directUsers) > 0 {
		rules = append(rules, map[string]any{"auth_user": directUsers, "outbound": "direct"})
	}
	if len(directAWGIPs) > 0 {
		rules = append(rules, map[string]any{"inbound": "amneziawg-in", "source_ip_cidr": directAWGIPs, "outbound": "direct"})
	}
	rules = append(rules,
		map[string]any{"protocol": "bittorrent", "outbound": "warp"},
		map[string]any{"domain_suffix": ipCheckDomains, "outbound": "warp"},
	)
	if telegramRoute {
		rules = append(rules,
			map[string]any{"ip_cidr": []string{"127.0.0.1/32"}, "port": []int{config.Ports.MTProtoBridge}, "outbound": "direct"},
			map[string]any{"ip_cidr": telegramCIDRs, "outbound": "direct"},
			map[string]any{"domain_suffix": telegramDomains, "outbound": "direct"},
		)
	}
	rules = append(rules, map[string]any{"rule_set": "ru-blocked", "outbound": "direct"})
	return map[string]any{
		"default_domain_resolver": "doh",
		"rule_set":                []map[string]any{remoteRuleSet("ru-blocked", ruBlockedURL)},
		"rules":                   rules,
		"final":                   "warp",
	}
}

// ruBypassRoute keeps a cascade entry node's Russian traffic local and sends blocked or foreign traffic upstream.
// When telegramRoute is enabled, Telegram CIDRs/domains and cascaded webproxy traffic are pinned to upstream before RU rules.
func ruBypassRoute(upstream string, telegramRoute, webproxyCascaded bool) map[string]any {
	var rules []map[string]any
	if webproxyCascaded {
		// Bypass sniff for opaque MTProto streams from local tproxy-server.
		rules = append(rules, map[string]any{"inbound": "webproxy-cascade", "outbound": upstream})
	}
	rules = append(rules, map[string]any{"action": "sniff"})
	if telegramRoute {
		rules = append(rules,
			map[string]any{"ip_cidr": telegramCIDRs, "outbound": upstream},
			map[string]any{"domain_suffix": telegramDomains, "outbound": upstream},
		)
	}
	rules = append(rules,
		map[string]any{"rule_set": "ru-blocked", "outbound": upstream},
		map[string]any{"domain_suffix": []string{"ru", "xn--p1ai", "su"}, "outbound": "direct"},
		map[string]any{"rule_set": []string{"ru-only", "geoip-ru"}, "outbound": "direct"},
	)
	return map[string]any{
		"default_domain_resolver": "doh",
		"rule_set": []map[string]any{
			remoteRuleSet("ru-blocked", ruBlockedURL),
			remoteRuleSet("ru-only", "https://github.com/ushan0v/forkop-lists/releases/latest/download/ru-only.srs"),
			remoteRuleSet("geoip-ru", "https://raw.githubusercontent.com/runetfreedom/russia-v2ray-rules-dat/release/sing-box/rule-set-geoip/geoip-ru.srs"),
		},
		"rules": rules,
		// Explicit: the AWG endpoint also counts as an outbound, so the default route is not guaranteed.
		"final": upstream,
	}
}
