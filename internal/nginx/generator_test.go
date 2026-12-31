package nginx_test

import (
	"strings"
	"testing"

	"github.com/rawizhere/uncut-core/internal/config"
	"github.com/rawizhere/uncut-core/internal/nginx"
	"github.com/rawizhere/uncut-core/internal/transport"
)

func baseRenderOpts() nginx.RenderOptions {
	return nginx.RenderOptions{
		Settings: config.Settings{
			Domain:            "node.example.com",
			RealityServerName: "www.samsung.com",
			Transport:         transport.Generate(),
		},
		InstallDir: "/opt/sing-box",
		SubsDir:    "/var/www/cdn/subs",
		LogDir:     "/opt/uncut/data/logs/nginx",
		WebRoot:    "/var/www/html",
		HasCert:    true,
	}
}

func TestServerConfigHardeningAndBots(t *testing.T) {
	cfg, err := nginx.GenerateServerConfig(baseRenderOpts())
	if err != nil {
		t.Fatalf("GenerateServerConfig: %v", err)
	}

	for _, want := range []string{
		"map $http_user_agent $sub_bot",
		"vkShare",
		"TelegramBot",
		"if ($sub_bot)",
		"ssl_session_tickets off;",
		"proxy_set_header Connection $connection_upgrade;",
		"proxy_intercept_errors on;",
		"proxy_set_header X-Forwarded-Proto $scheme;",
	} {
		if !strings.Contains(cfg, want) {
			t.Errorf("generated nginx config missing %q", want)
		}
	}
	if strings.Contains(cfg, `proxy_set_header Connection "upgrade";`) {
		t.Error("expected WS/Upgrade locations to use $connection_upgrade instead of hardcoded upgrade")
	}
	if strings.Count(cfg, "location ^~ /.well-known/acme-challenge/") != 2 {
		t.Error("expected both default_server and domain port-80 blocks to serve ACME HTTP-01 challenges")
	}
}

func TestServerConfigTogglesAndNoCert(t *testing.T) {
	opts := baseRenderOpts()
	opts.HasCert = false
	opts.Settings.WebProxyDisabled = true
	opts.Settings.DoHDisabled = true

	cfg, err := nginx.GenerateServerConfig(opts)
	if err != nil {
		t.Fatalf("GenerateServerConfig: %v", err)
	}
	for _, absent := range []string{"ssl_certificate ", "upstream tproxy_backend", "upstream doh_backend"} {
		if strings.Contains(cfg, absent) {
			t.Errorf("unexpected %q when cert/webproxy/doh disabled", absent)
		}
	}
}

func TestStreamConfigAndFiles(t *testing.T) {
	opts := baseRenderOpts()
	opts.Settings.MTProtoTLSDomain = "www.apple.com"

	stream, err := nginx.GenerateStreamConfig(opts.Settings)
	if err != nil {
		t.Fatalf("GenerateStreamConfig: %v", err)
	}
	for _, want := range []string{"www.samsung.com 127.0.0.1:18443;", "www.apple.com 127.0.0.1:12399;"} {
		if !strings.Contains(stream, want) {
			t.Errorf("stream config missing %q", want)
		}
	}

	opts.Settings.MTProtoTLSDomain = "www.samsung.com"
	if _, err := nginx.GenerateStreamConfig(opts.Settings); err == nil {
		t.Fatal("expected SNI collision error")
	}

	opts.Settings.MTProtoTLSDomain = "www.apple.com"
	files, err := nginx.Files(opts)
	if err != nil {
		t.Fatalf("Files: %v", err)
	}
	if len(files) != 3 {
		t.Fatalf("Files returned %d files, want 3", len(files))
	}
}

func TestRateLimits(t *testing.T) {
	opts := baseRenderOpts()
	files, err := nginx.Files(opts)
	if err != nil {
		t.Fatal(err)
	}
	limits := string(files[nginx.DefaultConfDir+"/00-uncut-limits.conf"])
	for _, want := range []string{`127.0.0.1 "";`, "$uncut_limit_key zone=anti_subs:", "$uncut_limit_key zone=anti_doh:"} {
		if !strings.Contains(limits, want) {
			t.Errorf("limits missing %q:\n%s", want, limits)
		}
	}
	server := string(files[nginx.DefaultConfDir+"/uncut.conf"])
	if !strings.HasPrefix(limits, "map_hash_bucket_size ") || strings.Contains(server, "map_hash_bucket_size") {
		t.Error("map_hash_bucket_size must come before the first map")
	}
	if strings.Count(server, "limit_req zone=anti_subs ") != 1 || strings.Count(server, "limit_req zone=anti_doh ") != 1 {
		t.Error("subscriptions and DoH must each use their own limit")
	}
}
