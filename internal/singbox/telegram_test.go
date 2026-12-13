package singbox_test

import (
	"encoding/json"
	"testing"

	"github.com/rawizhere/uncut-core/internal/config"
	"github.com/rawizhere/uncut-core/internal/singbox"
	"github.com/rawizhere/uncut-core/internal/transport"
)

func TestTelegramRouteCascadeEntry(t *testing.T) {
	base := config.Settings{
		Domain:    "entry.example.com",
		Transport: transport.Generate(),
		Upstream:  "hy2://pw@exit.example.com:443",
	}

	t.Run("off preserves default behavior", func(t *testing.T) {
		raw, err := singbox.GenerateConfig(base, nil)
		if err != nil {
			t.Fatalf("GenerateConfig: %v", err)
		}
		var cfg struct {
			Inbounds []map[string]any `json:"inbounds"`
			Route    struct {
				Rules []map[string]any `json:"rules"`
			} `json:"route"`
		}
		if err := json.Unmarshal(raw, &cfg); err != nil {
			t.Fatalf("unmarshal: %v", err)
		}
		for _, in := range cfg.Inbounds {
			if in["tag"] == "webproxy-cascade" {
				t.Fatal("unexpected webproxy-cascade inbound when telegram_route is off")
			}
		}
		for _, r := range cfg.Route.Rules {
			if r["inbound"] == "webproxy-cascade" || r["ip_cidr"] != nil {
				t.Fatalf("unexpected telegram rule when telegram_route is off: %v", r)
			}
		}
	})

	t.Run("on adds webproxy-cascade inbound and upstream telegram rules", func(t *testing.T) {
		s := base
		s.TelegramRoute = true
		raw, err := singbox.GenerateConfig(s, nil)
		if err != nil {
			t.Fatalf("GenerateConfig: %v", err)
		}
		var cfg struct {
			Inbounds []map[string]any `json:"inbounds"`
			Route    struct {
				Rules []map[string]any `json:"rules"`
			} `json:"route"`
		}
		if err := json.Unmarshal(raw, &cfg); err != nil {
			t.Fatalf("unmarshal: %v", err)
		}
		var wp map[string]any
		for _, in := range cfg.Inbounds {
			if in["tag"] == "webproxy-cascade" {
				wp = in
				break
			}
		}
		if wp == nil {
			t.Fatal("missing webproxy-cascade inbound")
		}
		if wp["type"] != "direct" || wp["listen_port"] != float64(config.Ports.MTProtoCascade) ||
			wp["override_address"] != "127.0.0.1" || wp["override_port"] != float64(config.Ports.MTProtoBridge) {
			t.Fatalf("unexpected webproxy-cascade inbound: %v", wp)
		}

		var hasInboundRule, hasCIDRRule, hasDomainRule bool
		var cidrIdx, ruIdx = -1, -1
		for i, r := range cfg.Route.Rules {
			if r["inbound"] == "webproxy-cascade" && r["outbound"] == "upstream" {
				hasInboundRule = true
			}
			if r["ip_cidr"] != nil && r["outbound"] == "upstream" {
				hasCIDRRule = true
				cidrIdx = i
			}
			if r["domain_suffix"] != nil && r["outbound"] == "upstream" {
				hasDomainRule = true
			}
			if rs, ok := r["rule_set"].([]any); ok && len(rs) > 0 && rs[0] == "ru-only" {
				ruIdx = i
			}
		}
		if !hasInboundRule || !hasCIDRRule || !hasDomainRule {
			t.Fatalf("missing telegram cascade rules: inbound=%v cidr=%v domain=%v", hasInboundRule, hasCIDRRule, hasDomainRule)
		}
		if ruIdx >= 0 && cidrIdx > ruIdx {
			t.Fatalf("telegram CIDR rule (idx %d) must come before ru-only rule (idx %d)", cidrIdx, ruIdx)
		}
	})

	t.Run("on with webproxy disabled omits webproxy-cascade inbound", func(t *testing.T) {
		s := base
		s.TelegramRoute = true
		s.WebProxyDisabled = true
		raw, err := singbox.GenerateConfig(s, nil)
		if err != nil {
			t.Fatalf("GenerateConfig: %v", err)
		}
		var cfg struct {
			Inbounds []map[string]any `json:"inbounds"`
			Route    struct {
				Rules []map[string]any `json:"rules"`
			} `json:"route"`
		}
		if err := json.Unmarshal(raw, &cfg); err != nil {
			t.Fatalf("unmarshal: %v", err)
		}
		for _, in := range cfg.Inbounds {
			if in["tag"] == "webproxy-cascade" {
				t.Fatal("unexpected webproxy-cascade inbound when webproxy is disabled")
			}
		}
		for _, r := range cfg.Route.Rules {
			if r["inbound"] == "webproxy-cascade" {
				t.Fatal("unexpected webproxy-cascade rule when webproxy is disabled")
			}
		}
	})
}

func TestTelegramRouteWARPExit(t *testing.T) {
	warpJSON, _ := json.Marshal(config.WARPAccount{
		PrivateKey:    "priv",
		PeerPublicKey: "pub",
		Address:       []string{"172.16.0.2/32"},
	})
	base := config.Settings{
		Domain:    "exit.example.com",
		Transport: transport.Generate(),
		Egress:    string(warpJSON),
	}

	t.Run("off preserves default WARP routing", func(t *testing.T) {
		raw, err := singbox.GenerateConfig(base, nil)
		if err != nil {
			t.Fatalf("GenerateConfig: %v", err)
		}
		var cfg struct {
			Route struct {
				Rules []map[string]any `json:"rules"`
				Final string           `json:"final"`
			} `json:"route"`
		}
		if err := json.Unmarshal(raw, &cfg); err != nil {
			t.Fatalf("unmarshal: %v", err)
		}
		if cfg.Route.Final != "warp" {
			t.Fatalf("final = %q, want warp", cfg.Route.Final)
		}
		var ipCheckIdx, ruBlockedIdx = -1, -1
		for i, r := range cfg.Route.Rules {
			if r["outbound"] == "direct" && (r["ip_cidr"] != nil || r["domain_suffix"] != nil) {
				t.Fatalf("unexpected telegram bypass rule when telegram_route is off: %v", r)
			}
			if r["outbound"] == "warp" && r["domain_suffix"] != nil {
				ipCheckIdx = i
			}
			if r["rule_set"] == "ru-blocked" && r["outbound"] == "direct" {
				ruBlockedIdx = i
			}
		}
		if ipCheckIdx < 0 {
			t.Fatal("missing IP-checker WARP pin rule")
		}
		if ruBlockedIdx < 0 || ipCheckIdx > ruBlockedIdx {
			t.Fatalf("IP-checker WARP rule (idx %d) must come before ru-blocked rule (idx %d)", ipCheckIdx, ruBlockedIdx)
		}
	})

	t.Run("on bypasses WARP for telegram CIDRs, domains, and cascaded webproxy", func(t *testing.T) {
		s := base
		s.TelegramRoute = true
		raw, err := singbox.GenerateConfig(s, nil)
		if err != nil {
			t.Fatalf("GenerateConfig: %v", err)
		}
		var cfg struct {
			Route struct {
				Rules []map[string]any `json:"rules"`
				Final string           `json:"final"`
			} `json:"route"`
		}
		if err := json.Unmarshal(raw, &cfg); err != nil {
			t.Fatalf("unmarshal: %v", err)
		}
		if cfg.Route.Final != "warp" {
			t.Fatalf("final = %q, want warp", cfg.Route.Final)
		}
		var hasLoopback, hasCIDR, hasDomain bool
		for _, r := range cfg.Route.Rules {
			if r["outbound"] != "direct" {
				continue
			}
			if r["port"] != nil && r["ip_cidr"] != nil {
				hasLoopback = true
			} else if r["ip_cidr"] != nil {
				hasCIDR = true
			} else if r["domain_suffix"] != nil {
				hasDomain = true
			}
		}
		if !hasLoopback || !hasCIDR || !hasDomain {
			t.Fatalf("missing WARP bypass rules: loopback=%v cidr=%v domain=%v", hasLoopback, hasCIDR, hasDomain)
		}
	})
}

func TestCleanWebProxySecrets(t *testing.T) {
	valid := "0123456789abcdef0123456789abcdef"
	got, err := config.CleanWebProxySecrets([]string{" " + valid + " ", "0123456789ABCDEF0123456789ABCDEF"})
	if err != nil || len(got) != 1 || got[0] != valid {
		t.Fatalf("CleanWebProxySecrets = %v, %v; want [%s]", got, err, valid)
	}
	if _, err := config.CleanWebProxySecrets([]string{"short"}); err == nil {
		t.Fatal("expected error for short secret")
	}
}

func TestExitNodeBackendOnlyMTProto(t *testing.T) {
	s := config.Settings{
		WebProxyDisabled:     true,
		WebProxyExtraSecrets: []string{"0123456789abcdef0123456789abcdef"},
	}
	if s.WebProxyEnabled() {
		t.Fatal("expected WebProxyEnabled false when WebProxyDisabled is true")
	}
	if !s.LocalMTProtoEnabled() {
		t.Fatal("expected LocalMTProtoEnabled true on exit node with WebProxyExtraSecrets")
	}
}
