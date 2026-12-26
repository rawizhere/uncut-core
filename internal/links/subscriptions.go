package links

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/url"
	"strconv"
	"strings"

	"github.com/rawizhere/uncut-core/internal/config"
)

func linkLabel(name, proto, tag string) string {
	label := fmt.Sprintf("%s-%s", name, proto)
	if IsValidTag(tag) {
		label += "-" + tag
	}
	return label
}

// IsValidTag reports whether s is 1-16 ASCII alphanumerics, dashes, or underscores safe in URL fragments.
func IsValidTag(s string) bool {
	if s == "" || len(s) > 16 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_' {
			continue
		}
		return false
	}
	return true
}

var xhttpExtraEncoded = func() string {
	extra, _ := json.Marshal(map[string]any{
		"xmux": map[string]string{
			"maxConcurrency":   "8-16",
			"hMaxReusableSecs": "180-600",
		},
		"xPaddingBytes": config.XHTTPPaddingBytes,
	})
	return base64.RawURLEncoding.EncodeToString(extra)
}()

func encodedLabel(name, proto, tag string) string {
	return url.PathEscape(linkLabel(name, proto, tag))
}

func GenerateVLESSRealityLink(client config.Client, s config.Settings) string {
	return fmt.Sprintf(
		"vless://%s@%s:%d?type=tcp&encryption=none&security=reality&pbk=%s&fp=%s&sni=%s&sid=%s&spx=%%2F&flow=xtls-rprx-vision#%s",
		url.PathEscape(client.UUID), s.Domain, s.ExternalTLSPort(),
		url.QueryEscape(s.RealityPubKey), url.QueryEscape(s.Fingerprint),
		url.QueryEscape(s.RealityServerName), url.QueryEscape(s.RealityShortID),
		encodedLabel(client.Name, "reality", s.Tag),
	)
}

func GenerateHysteria2Link(client config.Client, s config.Settings) string {
	pass := client.Password
	if pass == "" {
		pass = client.UUID
	}
	q := url.Values{}
	if s.Hysteria2Obfs != "" {
		q.Set("obfs", "salamander")
		q.Set("obfs-password", s.Hysteria2Obfs)
	}
	if s.Hysteria2HopPorts != "" {
		q.Set("mport", config.FormatHopPortsForURI(s.Hysteria2HopPorts))
	}
	link := fmt.Sprintf("hy2://%s@%s:443", url.User(pass).String(), s.Domain)
	if enc := q.Encode(); enc != "" {
		link += "?" + enc
	}
	return link + "#" + encodedLabel(client.Name, "hysteria2", s.Tag)
}

func GenerateVLESSWSLink(client config.Client, s config.Settings) string {
	return fmt.Sprintf(
		"vless://%s@%s:%d?type=ws&security=tls&path=%s&encryption=none&fp=%s#%s",
		url.PathEscape(client.UUID), s.Domain, s.ExternalTLSPort(),
		url.QueryEscape(s.Transport.WS), url.QueryEscape(s.Fingerprint),
		encodedLabel(client.Name, "ws", s.Tag),
	)
}

func GenerateXHTTPStealthLink(client config.Client, s config.Settings) string {
	return fmt.Sprintf(
		"vless://%s@%s:%d?type=xhttp&security=tls&path=%s&encryption=none&mode=%s&host=%s&fp=%s&extra=%s#%s",
		url.PathEscape(client.UUID), s.Domain, s.ExternalTLSPort(),
		url.QueryEscape(s.Transport.XHTTP), url.QueryEscape(config.XHTTPMode),
		url.QueryEscape(s.Domain), url.QueryEscape(s.Fingerprint),
		xhttpExtraEncoded, encodedLabel(client.Name, "xhttp", s.Tag),
	)
}

func GenerateVLESSHTTPUpgradeLink(client config.Client, s config.Settings) string {
	return fmt.Sprintf(
		"vless://%s@%s:%d?type=httpupgrade&security=tls&path=%s&encryption=none&host=%s&fp=%s#%s",
		url.PathEscape(client.UUID), s.Domain, s.ExternalTLSPort(),
		url.QueryEscape(s.Transport.Upgrade), url.QueryEscape(s.Domain),
		url.QueryEscape(s.Fingerprint), encodedLabel(client.Name, "httpupgrade", s.Tag),
	)
}

func GenerateVLESSGRPCLink(client config.Client, s config.Settings) string {
	return fmt.Sprintf(
		"vless://%s@%s:%d?type=grpc&security=tls&serviceName=%s&encryption=none&host=%s&fp=%s#%s",
		url.PathEscape(client.UUID), s.Domain, s.ExternalTLSPort(),
		url.QueryEscape(s.Transport.GRPC), url.QueryEscape(s.Domain),
		url.QueryEscape(s.Fingerprint), encodedLabel(client.Name, "grpc", s.Tag),
	)
}

// GenerateAmneziaWGLink renders a wireguard:// share link with AmneziaWG 3.1 obfuscation params.
func GenerateAmneziaWGLink(client config.Client, s config.Settings) string {
	a := client.AWG
	if a == nil || a.PrivKey == "" {
		return ""
	}
	q := url.Values{}
	q.Set("address", a.IP)
	q.Set("publickey", s.AmneziaWGPubKey)
	if a.PSK != "" {
		q.Set("presharedkey", a.PSK)
	}
	q.Set("mtu", strconv.Itoa(config.AmneziaWGMTU))
	q.Set("header_protection_key", s.AmneziaWGHeaderKey)
	q.Set("content_padding_addition", config.AmneziaWGPadding)
	obfs := s.AWGObfsParams()
	q.Set("jc", strconv.Itoa(obfs.Jc))
	q.Set("jmin", strconv.Itoa(obfs.Jmin))
	q.Set("jmax", strconv.Itoa(obfs.Jmax))
	q.Set("s1", strconv.Itoa(obfs.S1))
	q.Set("s2", strconv.Itoa(obfs.S2))
	q.Set("s3", strconv.Itoa(obfs.S3))
	q.Set("s4", strconv.Itoa(obfs.S4))
	q.Set("h1", strconv.Itoa(obfs.H1))
	q.Set("h2", strconv.Itoa(obfs.H2))
	q.Set("h3", strconv.Itoa(obfs.H3))
	q.Set("h4", strconv.Itoa(obfs.H4))
	return fmt.Sprintf("wireguard://%s@%s:%d?%s#%s",
		url.QueryEscape(a.PrivKey), s.Domain, s.AmneziaWGPort(), q.Encode(), encodedLabel(client.Name, "amneziawg", s.Tag))
}

// GenerateAmneziaWGConf renders a standard AmneziaWG .conf file for routers and native clients.
func GenerateAmneziaWGConf(client config.Client, s config.Settings) string {
	a := client.AWG
	if a == nil || a.PrivKey == "" {
		return ""
	}
	obfs := s.AWGObfsParams()
	var b strings.Builder
	fmt.Fprintf(&b, "[Interface]\n")
	fmt.Fprintf(&b, "PrivateKey = %s\n", a.PrivKey)
	fmt.Fprintf(&b, "Address = %s\n", a.IP)
	fmt.Fprintf(&b, "DNS = %s\n", strings.Join(s.AmneziaWGDNS(), ", "))
	fmt.Fprintf(&b, "MTU = %d\n", config.AmneziaWGMTU)
	fmt.Fprintf(&b, "Jc = %d\n", obfs.Jc)
	fmt.Fprintf(&b, "Jmin = %d\n", obfs.Jmin)
	fmt.Fprintf(&b, "Jmax = %d\n", obfs.Jmax)
	fmt.Fprintf(&b, "S1 = %d\n", obfs.S1)
	fmt.Fprintf(&b, "S2 = %d\n", obfs.S2)
	fmt.Fprintf(&b, "S3 = %d\n", obfs.S3)
	fmt.Fprintf(&b, "S4 = %d\n", obfs.S4)
	fmt.Fprintf(&b, "H1 = %d\n", obfs.H1)
	fmt.Fprintf(&b, "H2 = %d\n", obfs.H2)
	fmt.Fprintf(&b, "H3 = %d\n", obfs.H3)
	fmt.Fprintf(&b, "H4 = %d\n", obfs.H4)
	if s.AmneziaWGHeaderKey != "" {
		fmt.Fprintf(&b, "# AmneziaWG 3.1 header_protection_key = %s\n", s.AmneziaWGHeaderKey)
		fmt.Fprintf(&b, "# AmneziaWG 3.1 content_padding_addition = %s\n", config.AmneziaWGPadding)
	}
	fmt.Fprintf(&b, "\n[Peer]\n")
	fmt.Fprintf(&b, "PublicKey = %s\n", s.AmneziaWGPubKey)
	if a.PSK != "" {
		fmt.Fprintf(&b, "PresharedKey = %s\n", a.PSK)
	}
	fmt.Fprintf(&b, "Endpoint = %s:%d\n", s.Domain, s.AmneziaWGPort())
	fmt.Fprintf(&b, "AllowedIPs = 0.0.0.0/0, ::/0\n")
	fmt.Fprintf(&b, "PersistentKeepalive = 25\n")
	return b.String()
}

func GenerateClientLinks(client config.Client, s config.Settings) []string {
	out := make([]string, 0)
	for _, proto := range config.EffectiveProtocols(client, s.Protocols) {
		var link string
		switch config.InboundProtocol(proto) {
		case config.ProtoVLESSReality:
			link = GenerateVLESSRealityLink(client, s)
		case config.ProtoHysteria2:
			link = GenerateHysteria2Link(client, s)
		case config.ProtoVLESSWS:
			link = GenerateVLESSWSLink(client, s)
		case config.ProtoXHTTPStealth:
			link = GenerateXHTTPStealthLink(client, s)
		case config.ProtoVLESSHTTPUpgrade:
			link = GenerateVLESSHTTPUpgradeLink(client, s)
		case config.ProtoVLESSGRPC:
			link = GenerateVLESSGRPCLink(client, s)
		case config.ProtoAmneziaWG:
			link = GenerateAmneziaWGLink(client, s)
		}
		if link != "" {
			out = append(out, link)
		}
	}
	return out
}

func GenerateSubscriptionPayload(client config.Client, s config.Settings) string {
	list := GenerateClientLinks(client, s)
	joined := strings.Join(list, "\n")
	if len(joined) > 0 {
		joined += "\n"
	}
	return base64.StdEncoding.EncodeToString([]byte(joined))
}
