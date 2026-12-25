package main

import (
	"bytes"
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/rawizhere/uncut-core/internal/config"
	"github.com/rawizhere/uncut-core/internal/db"
	"github.com/rawizhere/uncut-core/internal/nodeops"
)

type noopReloader struct{ count int }

func (r *noopReloader) Reload(context.Context, ...string) error { r.count++; return nil }
func (r *noopReloader) ForceReload(context.Context) error       { r.count++; return nil }

func runCLI(t *testing.T, dir string, rel nodeops.Reloader, args ...string) (string, error) {
	t.Helper()
	app := &cliApp{reloader: rel}
	cmd := newRootCmd(app)
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&out)
	cmd.SetArgs(append([]string{"--data-dir", dir, "--install-dir", dir}, args...))
	err := cmd.Execute()
	app.close()
	return out.String(), err
}

func seedCLIStore(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	s, err := db.New(filepath.Join(dir, "uncut.db"))
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SetSetting(config.KeyDomain, "node.example.com"); err != nil {
		t.Fatal(err)
	}
	_ = s.Close()
	return dir
}

func TestCLIBreakingGateAndJSON(t *testing.T) {
	dir := seedCLIStore(t)
	rel := &noopReloader{}

	// Add client and verify --json output.
	out, err := runCLI(t, dir, rel, "add", "alice", "--json")
	if err != nil {
		t.Fatalf("add alice: %v", err)
	}
	var view nodeops.ClientView
	if err := json.Unmarshal([]byte(out), &view); err != nil || view.Name != "alice" || view.UUID == "" {
		t.Fatalf("unexpected add --json: %q err=%v", out, err)
	}

	// Breaking command refuses without --yes.
	if _, err := runCLI(t, dir, rel, "del", "alice"); err == nil || !strings.Contains(err.Error(), "--yes") {
		t.Fatalf("expected --yes error for del, got %v", err)
	}
	if _, err := runCLI(t, dir, rel, "del", "alice", "--yes"); err != nil {
		t.Fatalf("del --yes failed: %v", err)
	}

	// Mutually exclusive flags fail cleanly.
	if _, err := runCLI(t, dir, rel, "set-webproxy", "--on", "--off"); err == nil {
		t.Fatal("expected error for --on and --off together")
	}
	if _, err := runCLI(t, dir, rel, "set-dns", "--clear", "--awg", "1.1.1.1"); err == nil {
		t.Fatal("expected error for --clear with --awg")
	}

	// Port commands emit unified host.sh hint containing all active non-default ports.
	if _, err := runCLI(t, dir, rel, "set-awg-port", "51820", "--yes"); err != nil {
		t.Fatalf("set-awg-port: %v", err)
	}
	out, err = runCLI(t, dir, rel, "set-tls-port", "8443", "--yes")
	if err != nil {
		t.Fatalf("set-tls-port: %v", err)
	}
	if !strings.Contains(out, "AWGPORT=51820 TLSPORT=8443 deployments/host.sh") {
		t.Fatalf("expected unified host.sh hint, got:\n%s", out)
	}
}
