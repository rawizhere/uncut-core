package links_test

import (
	"encoding/base64"
	"net/url"
	"strings"
	"testing"

	"github.com/rawizhere/uncut-core/internal/config"
	"github.com/rawizhere/uncut-core/internal/links"
	"github.com/rawizhere/uncut-core/internal/transport"
)

func TestGenerateAmneziaWGConf(t *testing.T) {
	s := config.Settings{
		Domain:             "node.example.com",
		AmneziaWGPubKey:    "serverPubKey==",
		AmneziaWGHeaderKey: "headerKey==",
		AWGPort:            51840,
		AmneziaWGObfs: &config.AWGObfs{
			Jc: 4, Jmin: 40, Jmax: 70,
			S1: 20, S2: 30, S3: 40, S4: 25,
			H1: 100001, H2: 200002, H3: 300003, H4: 400004,
		},
	}
	c := config.Client{
		Name: "router",
		AWG: &config.ClientAWG{
			PrivKey: "clientPrivKey==",
			PubKey:  "clientPubKey==",
			PSK:     "presharedKey==",
			IP:      "10.8.0.2/32",
		},
	}

	got := links.GenerateAmneziaWGConf(c, s)
	for _, want := range []string{
		"[Interface]",
		"PrivateKey = clientPrivKey==",
		"Address = 10.8.0.2/32",
		"DNS = 9.9.9.9, 149.112.112.112",
		"Jc = 4",
		"H4 = 400004",
		"\nHeaderProtectionKey = headerKey==\n",
		"\nContentPaddingAddition = 0-32\n",
		"[Peer]",
		"PublicKey = serverPubKey==",
		"PresharedKey = presharedKey==",
		"Endpoint = node.example.com:51840",
		"AllowedIPs = 0.0.0.0/0, ::/0",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("GenerateAmneziaWGConf missing %q:\n%s", want, got)
		}
	}

	if empty := links.GenerateAmneziaWGConf(config.Client{Name: "nokey"}, s); empty != "" {
		t.Errorf("expected empty conf for client without AWG private key, got %q", empty)
	}

	s.AWGDNS = []string{"1.1.1.1", "8.8.8.8"}
	if custom := links.GenerateAmneziaWGConf(c, s); !strings.Contains(custom, "DNS = 1.1.1.1, 8.8.8.8\n") {
		t.Errorf("expected custom AWG DNS in conf:\n%s", custom)
	}
}

func TestHysteria2HostileObfsPasswordEscaping(t *testing.T) {
	s := config.Settings{
		Domain:            "node.example.com",
		Hysteria2Obfs:     "a&b#c%d+e=f",
		Hysteria2HopPorts: "20000:30000",
	}
	c := config.Client{Name: "alice", UUID: "u-1", Password: "pw"}
	raw := links.GenerateHysteria2Link(c, s)
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatalf("url.Parse(%q): %v", raw, err)
	}
	if got := u.Query().Get("obfs-password"); got != s.Hysteria2Obfs {
		t.Fatalf("obfs-password = %q, want %q (raw=%q)", got, s.Hysteria2Obfs, raw)
	}
	if got := u.Query().Get("mport"); got != "20000-30000" {
		t.Fatalf("mport = %q, want 20000-30000", got)
	}
}

func TestSubscriptionPayloadAndTelegramLinks(t *testing.T) {
	tr := transport.Generate()
	s := config.Settings{
		Domain:            "node.example.com",
		Transport:         tr,
		RealityServerName: "www.samsung.com",
		RealityPubKey:     "pbk",
		Fingerprint:       "firefox",
		AmneziaWGPubKey:   "srvpub",
		Protocols:         []string{string(config.ProtoVLESSReality), string(config.ProtoAmneziaWG)},
	}
	c := config.Client{
		Name: "alice",
		UUID: "u-1",
		AWG:  &config.ClientAWG{PrivKey: "priv=", PubKey: "pub=", PSK: "psk=", IP: "10.8.0.2/32"},
	}

	b64 := links.GenerateSubscriptionPayload(c, s)
	decoded, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		t.Fatalf("DecodeString: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(decoded)), "\n")
	if len(lines) != 2 || !strings.HasPrefix(lines[0], "vless://") || !strings.HasPrefix(lines[1], "wireguard://") {
		t.Fatalf("unexpected subscription payload:\n%s", decoded)
	}

	secret := "0123456789abcdef0123456789abcdef"
	if got := links.BridgeURL("node.example.com", 8443, secret); !strings.HasPrefix(got, "https://node.example.com:8443/?bridge=") {
		t.Fatalf("unexpected BridgeURL: %q", got)
	}
	if got := links.WebProxyURL("node.example.com", 443, secret); got != "tg://webproxy?server=node.example.com&port=443&secret="+secret {
		t.Fatalf("unexpected WebProxyURL: %q", got)
	}
	if got := links.TMeProxyURL("node.example.com", 8443, "ee"+secret); got != "https://t.me/proxy?server=node.example.com&port=8443&secret=ee"+secret {
		t.Fatalf("unexpected TMeProxyURL: %q", got)
	}
}

func TestDoHAndQR(t *testing.T) {
	tr := transport.Generate()
	s := config.Settings{Domain: "node.example.com", TLSPort: 8443, Transport: tr}
	doh := links.DoHURL(s)
	if !strings.HasPrefix(doh, "https://node.example.com:8443/") || !strings.HasSuffix(doh, "/dns-query") {
		t.Fatalf("unexpected DoHURL: %q", doh)
	}
	s.DoHDisabled = true
	if links.DoHURL(s) != "" {
		t.Fatal("expected empty DoHURL when disabled")
	}
	qr, err := links.RenderASCIIQR("https://node.example.com/sub")
	if err != nil || len(qr) == 0 {
		t.Fatalf("RenderASCIIQR failed: err=%v len=%d", err, len(qr))
	}
}
