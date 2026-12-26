package singbox_test

import (
	"encoding/json"
	"testing"

	"github.com/rawizhere/uncut-core/internal/config"
	"github.com/rawizhere/uncut-core/internal/links"
	"github.com/rawizhere/uncut-core/internal/singbox"
	"github.com/rawizhere/uncut-core/internal/transport"
)

// Links one node issues must parse into a working cascade outbound on another: the generator and the parser share a format.
func TestUpstreamParsesIssuedLinks(t *testing.T) {
	s := config.Settings{Domain: "exit.example.com", Transport: transport.Generate(), Fingerprint: "firefox",
		RealityServerName: "www.example.org", RealityPubKey: "pbk", RealityShortID: "abcd",
		Hysteria2HopPorts: "36000:46000", Hysteria2Obfs: "ob"}
	c := config.Client{UUID: "u-1", Name: "c", Password: "pw"}
	for _, tc := range []struct {
		link        string
		typ, secret string
		check       func(map[string]any) bool
	}{
		{links.GenerateHysteria2Link(c, s), "hysteria2", "pw", func(o map[string]any) bool {
			return o["server_ports"].([]string)[0] == "36000:46000" && o["obfs"].(map[string]any)["password"] == "ob"
		}},
		{links.GenerateXHTTPStealthLink(c, s), "vless", "u-1", func(o map[string]any) bool {
			return o["transport"].(map[string]any)["path"] == s.Transport.XHTTP
		}},
		{links.GenerateVLESSRealityLink(c, s), "vless", "u-1", func(o map[string]any) bool {
			r := o["tls"].(map[string]any)["reality"].(map[string]any)
			return o["flow"] == "xtls-rprx-vision" && r["public_key"] == "pbk" && r["short_id"] == "abcd"
		}},
		{links.GenerateVLESSWSLink(c, s), "vless", "u-1", func(o map[string]any) bool {
			return o["transport"].(map[string]any)["path"] == s.Transport.WS
		}},
		{links.GenerateVLESSGRPCLink(c, s), "vless", "u-1", func(o map[string]any) bool {
			return o["transport"].(map[string]any)["service_name"] == s.Transport.GRPC
		}},
	} {
		o, err := singbox.UpstreamOutbound(tc.link)
		if err != nil {
			t.Fatalf("%s: %v", tc.link, err)
		}
		secret := o["password"]
		if tc.typ == "vless" {
			secret = o["uuid"]
		}
		if o["type"] != tc.typ || o["server"] != "exit.example.com" || o["server_port"] != 443 || secret != tc.secret || !tc.check(o) {
			t.Errorf("%s parsed wrong: %v", tc.link, o)
		}
	}
}

func TestGenerateConfigUpstream(t *testing.T) {
	s := config.Settings{
		Domain:    "entry.example.com",
		Transport: transport.Generate(),
		Upstream:  "hy2://pw@exit.example.com:443",
	}
	raw, err := singbox.GenerateConfig(s, nil, singbox.RenderOptions{})
	if err != nil {
		t.Fatalf("GenerateConfig: %v", err)
	}
	var cfg struct {
		Outbounds []map[string]any `json:"outbounds"`
		Route     map[string]any   `json:"route"`
	}
	if err := json.Unmarshal(raw, &cfg); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	var ups map[string]any
	for _, o := range cfg.Outbounds {
		if o["tag"] == "upstream" {
			ups = o
			break
		}
	}
	if ups == nil {
		t.Fatal("missing upstream outbound")
	}
	if ups["type"] != "urltest" || ups["url"] != "https://www.gstatic.com/generate_204" ||
		ups["interval"] != "2m" || ups["tolerance"] != float64(100) {
		t.Errorf("unexpected upstream outbound: %v", ups)
	}
	if cfg.Route["default_domain_resolver"] != "doh" {
		t.Errorf("default_domain_resolver = %v, want doh", cfg.Route["default_domain_resolver"])
	}
	ruleSets, _ := cfg.Route["rule_set"].([]any)
	for _, rs := range ruleSets {
		m, _ := rs.(map[string]any)
		hc, _ := m["http_client"].(map[string]any)
		if hc["detour"] != "upstream" {
			t.Errorf("rule_set %v detour = %v, want upstream", m["tag"], hc["detour"])
		}
	}
}

func TestDirectNodePrivateRejectAndCascadeValidation(t *testing.T) {
	s := config.Settings{
		Domain:    "node.example.com",
		Transport: transport.Generate(),
	}
	raw, err := singbox.GenerateConfig(s, nil, singbox.RenderOptions{})
	if err != nil {
		t.Fatalf("GenerateConfig direct: %v", err)
	}
	var cfg struct {
		DNS   map[string]any `json:"dns"`
		Route struct {
			DefaultDomainResolver string           `json:"default_domain_resolver"`
			Rules                 []map[string]any `json:"rules"`
			Final                 string           `json:"final"`
		} `json:"route"`
	}
	if err := json.Unmarshal(raw, &cfg); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if cfg.Route.DefaultDomainResolver != "local" || cfg.Route.Final != "direct" || cfg.DNS == nil {
		t.Fatalf("unexpected direct dns/route: dns=%v resolver=%q final=%q", cfg.DNS, cfg.Route.DefaultDomainResolver, cfg.Route.Final)
	}
	resolveIdx, rejectIdx := -1, -1
	for i, r := range cfg.Route.Rules {
		if r["action"] == "resolve" && resolveIdx < 0 {
			resolveIdx = i
		}
		if r["ip_is_private"] == true && r["action"] == "reject" && rejectIdx < 0 {
			rejectIdx = i
		}
	}
	if resolveIdx < 0 || rejectIdx <= resolveIdx {
		t.Fatalf("expected resolve (%d) before ip_is_private reject (%d)", resolveIdx, rejectIdx)
	}

	s.Upstream = "   \n\t  "
	if _, err := singbox.GenerateConfig(s, nil, singbox.RenderOptions{}); err == nil {
		t.Fatal("expected error for whitespace-only upstream")
	}

	if _, err := singbox.UpstreamOutbound("vless://u-1@exit.example.com:443?security=reality&sni=www.samsung.com"); err == nil {
		t.Fatal("expected error for vless reality missing pbk")
	}
	if _, err := singbox.UpstreamOutbound("vless://u-1@exit.example.com:443?security=reality&pbk=abc"); err == nil {
		t.Fatal("expected error for vless reality missing sni")
	}
}
