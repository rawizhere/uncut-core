package nginx_test

import (
	"strings"
	"testing"

	"github.com/rawizhere/uncut-core/internal/config"
	"github.com/rawizhere/uncut-core/internal/nginx"
	"github.com/rawizhere/uncut-core/internal/transport"
)

func TestServerConfigBlocksPreviewBotsOnSubscriptions(t *testing.T) {
	cfg := nginx.GenerateServerConfig(nginx.RenderOptions{
		Settings: config.Settings{
			Domain:    "node.example.com",
			Transport: transport.Generate(),
		},
		InstallDir: "/opt/sing-box",
		SubsDir:    "/var/www/cdn/subs",
		LogDir:     "/opt/uncut/data/logs/nginx",
		WebRoot:    "/var/www/html",
		HasCert:    true,
	})

	for _, want := range []string{
		"map $http_user_agent $sub_bot",
		"vkShare",
		"TelegramBot",
		"if ($sub_bot)",
		"return 404;",
	} {
		if !strings.Contains(cfg, want) {
			t.Errorf("generated nginx config missing %q", want)
		}
	}
}
