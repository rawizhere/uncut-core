package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/rawizhere/uncut-core/internal/config"
	"github.com/rawizhere/uncut-core/internal/db"
	"github.com/rawizhere/uncut-core/internal/nodeops"
	"github.com/rawizhere/uncut-core/internal/setup"
	"github.com/rawizhere/uncut-core/internal/transport"
)

type noopReloader struct {
	count int
	err   error
}

func (r *noopReloader) Reload(context.Context, ...string) error { r.count++; return r.err }
func (r *noopReloader) ForceReload(context.Context) error       { r.count++; return r.err }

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
	if err := setup.SaveTransport(s, transport.Generate()); err != nil {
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

func TestCLIRejectsArgs(t *testing.T) {
	dir := seedCLIStore(t)
	s, err := db.New(filepath.Join(dir, "uncut.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	if err := s.SetSetting(config.KeyMTProtoTLSDomain, "mask.example.org"); err != nil {
		t.Fatal(err)
	}
	rel := &noopReloader{}
	for _, args := range [][]string{
		{"set-mtproto-tls", "--yes"},
		{"set-mtproto-tls", "--domain", "", "--yes"},
		{"set-mtproto-tls", "a.example.org", "b.example.org", "--yes"},
		{"set-mtproto-tls", "a.example.org", "--domain", "b.example.org", "--yes"},
		{"set-mtproto-tls", "a.example.org", "--clear", "--yes"},
		{"set-egress"},
		{"set-egress", "other"},
		{"set-egress", "--clear", "warp"},
		{"set-egress", "--clear", "other"},
		{"set-sni", "a.example.org", "--host", "b.example.org", "--yes"},
		{"rotate-paths", "alice", "--yes"},
		{"set-protocols", "--protocols", "vless-ws", "vless-grpc"},
		{"sync-ip", "203.0.113.1"},
		{"renew-cert", "example.org"},
		{"backup", "file.db"},
	} {
		if _, err := runCLI(t, dir, rel, args...); err == nil {
			t.Errorf("%v: expected an error", args)
		}
	}
	if got, err := s.GetSetting(config.KeyMTProtoTLSDomain); err != nil || got != "mask.example.org" || rel.count != 0 {
		t.Fatalf("rejected commands changed state: domain=%q reloads=%d err=%v", got, rel.count, err)
	}

	// The positional domain is used: validation rejects it for matching the node domain.
	if _, err := runCLI(t, dir, rel, "set-mtproto-tls", "node.example.com", "--yes"); err == nil || strings.Contains(err.Error(), "--clear") {
		t.Fatalf("positional domain ignored: %v", err)
	}
	if out, err := runCLI(t, dir, rel, "set-mtproto-tls", "--clear", "--yes"); err != nil || !strings.Contains(out, "disabled") {
		t.Fatalf("out=%q err=%v", out, err)
	}
	if got, _ := s.GetSetting(config.KeyMTProtoTLSDomain); got != "" {
		t.Fatalf("domain not cleared: %q", got)
	}
}

func TestCLISingboxSwitchFailure(t *testing.T) {
	dir := t.TempDir()
	bin := filepath.Join(dir, "bin", "sing-box")
	if err := os.MkdirAll(filepath.Dir(bin), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(bin, []byte("old"), 0o755); err != nil {
		t.Fatal(err)
	}
	failure := errors.New("no start")
	if _, err := runCLI(t, dir, &noopReloader{err: failure}, "singbox-version", "--reset"); !errors.Is(err, failure) {
		t.Fatalf("a failed switch must fail the command, got %v", err)
	}
	if _, err := os.Stat(bin); err != nil {
		t.Fatalf("previous binary not restored: %v", err)
	}
	out, err := runCLI(t, dir, &noopReloader{}, "singbox-version", "--reset")
	if err != nil || !strings.Contains(out, "override removed") {
		t.Fatalf("out=%q err=%v", out, err)
	}
}

func TestCLIDataDirError(t *testing.T) {
	file := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := runCLI(t, filepath.Join(file, "data"), &noopReloader{}, "list"); err == nil || !strings.Contains(err.Error(), "create data directory") {
		t.Fatal(err)
	}
}

func TestCLIInfoOutput(t *testing.T) {
	out, err := runCLI(t, seedCLIStore(t), &noopReloader{}, "info")
	if err != nil || !strings.Contains(out, "node.example.com") {
		t.Fatalf("out=%q err=%v", out, err)
	}
}
