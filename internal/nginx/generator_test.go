package nginx_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/rawizhere/uncut-core/internal/nginx"
	"github.com/rawizhere/uncut-core/internal/transport"
)

func TestServerConfigBlocksPreviewBotsOnSubscriptions(t *testing.T) {
	dir := t.TempDir()
	certDir := filepath.Join(dir, "certs", "certificates")
	if err := os.MkdirAll(certDir, 0o755); err != nil {
		t.Fatalf("mkdir certs: %v", err)
	}
	for _, ext := range []string{".crt", ".key"} {
		if err := os.WriteFile(filepath.Join(certDir, "node.example.com"+ext), []byte("stub"), 0o600); err != nil {
			t.Fatalf("write stub cert: %v", err)
		}
	}

	cfg := nginx.GenerateServerConfig(nginx.GeneratorOptions{
		Domain:     "node.example.com",
		InstallDir: dir,
		SubsDir:    filepath.Join(dir, "subs"),
		LogDir:     filepath.Join(dir, "logs"),
		WebRoot:    filepath.Join(dir, "www"),
		Transport:  transport.Generate(),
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
