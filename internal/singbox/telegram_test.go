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
		raw, err := singbox.GenerateConfig(base, nil, singbox.RenderOptions{})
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
		raw, err := singbox.GenerateConfig(s, nil, singbox.RenderOptions{})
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
		raw, err := singbox.GenerateConfig(s, nil, singbox.RenderOptions{})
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
		raw, err := singbox.GenerateConfig(base, nil, singbox.RenderOptions{})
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

	t.Run("on bypasses WARP for telegram CIDRs and domains; loopback 2398 requires extra secrets", func(t *testing.T) {
		s := base
		s.TelegramRoute = true
		raw, err := singbox.GenerateConfig(s, nil, singbox.RenderOptions{})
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
		var hasLoopback, hasCIDR, hasDomain, hasPrivateReject bool
		var resolveIdx, rejectIdx, sniffIdx = -1, -1, -1
		for i, r := range cfg.Route.Rules {
			if r["action"] == "resolve" && resolveIdx < 0 {
				resolveIdx = i
			}
			if r["ip_is_private"] == true && r["action"] == "reject" {
				hasPrivateReject = true
				if rejectIdx < 0 {
					rejectIdx = i
				}
			}
			if r["action"] == "sniff" && sniffIdx < 0 {
				sniffIdx = i
			}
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
		if hasLoopback {
			t.Fatal("unexpected 127.0.0.1:2398 direct rule without WebProxyExtraSecrets")
		}
		if !hasCIDR || !hasDomain || !hasPrivateReject {
			t.Fatalf("missing WARP rules: cidr=%v domain=%v privateReject=%v", hasCIDR, hasDomain, hasPrivateReject)
		}
		if resolveIdx < 0 || rejectIdx <= resolveIdx || sniffIdx <= rejectIdx {
			t.Fatalf("expected resolve (%d) < private reject (%d) < sniff (%d)", resolveIdx, rejectIdx, sniffIdx)
		}

		s.WebProxyExtraSecrets = []string{"0123456789abcdef0123456789abcdef"}
		raw2, err := singbox.GenerateConfig(s, nil, singbox.RenderOptions{})
		if err != nil {
			t.Fatalf("GenerateConfig with extra secrets: %v", err)
		}
		var cfg2 struct {
			Route struct {
				Rules []map[string]any `json:"rules"`
			} `json:"route"`
		}
		if err := json.Unmarshal(raw2, &cfg2); err != nil {
			t.Fatalf("unmarshal: %v", err)
		}
		loopIdx, rejectIdx2, sniffIdx2 := -1, -1, -1
		for i, r := range cfg2.Route.Rules {
			if r["outbound"] == "direct" && r["port"] != nil && r["ip_cidr"] != nil && loopIdx < 0 {
				loopIdx = i
			}
			if r["ip_is_private"] == true && r["action"] == "reject" && rejectIdx2 < 0 {
				rejectIdx2 = i
			}
			if r["action"] == "sniff" && sniffIdx2 < 0 {
				sniffIdx2 = i
			}
		}
		if loopIdx < 0 || loopIdx >= rejectIdx2 || loopIdx >= sniffIdx2 {
			t.Fatalf("127.0.0.1:2398 (%d) must precede private reject (%d) and sniff (%d)", loopIdx, rejectIdx2, sniffIdx2)
		}
	})

	t.Run("per-client direct egress bypasses WARP via auth_user and AWG source_ip_cidr", func(t *testing.T) {
		clients := []config.Client{
			{
				UUID:   "u-direct",
				Name:   "macbook",
				Egress: "direct",
				AWG:    &config.ClientAWG{PubKey: "pk1", PSK: "psk1", IP: "10.8.0.2/32"},
			},
			{
				UUID: "u-warp",
				Name: "cascade-app1",
				AWG:  &config.ClientAWG{PubKey: "pk2", PSK: "psk2", IP: "10.8.0.3/32"},
			},
			{
				UUID:     "u-disabled",
				Name:     "off",
				Disabled: true,
				Egress:   "direct",
				AWG:      &config.ClientAWG{PubKey: "pk3", PSK: "psk3", IP: "10.8.0.4/32"},
			},
		}
		raw, err := singbox.GenerateConfig(base, clients, singbox.RenderOptions{})
		if err != nil {
			t.Fatalf("GenerateConfig: %v", err)
		}
		var cfg struct {
			Route struct {
				Rules []map[string]any `json:"rules"`
			} `json:"route"`
		}
		if err := json.Unmarshal(raw, &cfg); err != nil {
			t.Fatalf("unmarshal: %v", err)
		}
		var authIdx, awgIdx, btIdx = -1, -1, -1
		for i, r := range cfg.Route.Rules {
			if users, ok := r["auth_user"].([]any); ok && r["outbound"] == "direct" {
				if len(users) != 1 || users[0] != "macbook" {
					t.Fatalf("unexpected auth_user direct rule: %v", r)
				}
				authIdx = i
			}
			if cidrs, ok := r["source_ip_cidr"].([]any); ok && r["inbound"] == "amneziawg-in" && r["outbound"] == "direct" {
				if len(cidrs) != 1 || cidrs[0] != "10.8.0.2/32" {
					t.Fatalf("unexpected AWG direct rule: %v", r)
				}
				awgIdx = i
			}
			if r["protocol"] == "bittorrent" {
				btIdx = i
			}
		}
		if authIdx < 0 || awgIdx < 0 {
			t.Fatalf("missing per-client direct rules: auth=%d awg=%d", authIdx, awgIdx)
		}
		if btIdx < 0 || authIdx > btIdx || awgIdx > btIdx {
			t.Fatalf("per-client direct rules (auth=%d, awg=%d) must come before bittorrent/warp rules (%d)", authIdx, awgIdx, btIdx)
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
