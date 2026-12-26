package nodeops

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/rawizhere/uncut-core/internal/config"
	"github.com/rawizhere/uncut-core/internal/db"
	"github.com/rawizhere/uncut-core/internal/setup"
	"github.com/rawizhere/uncut-core/internal/transport"
)

type stubReloader struct {
	reloads [][]string
	forced  int
	err     error
}

func (r *stubReloader) Reload(_ context.Context, restart ...string) error {
	r.reloads = append(r.reloads, restart)
	return r.err
}

func (r *stubReloader) ForceReload(_ context.Context) error {
	r.forced++
	return r.err
}

func newTestNode(t *testing.T) (*Node, *db.Store, *stubReloader) {
	t.Helper()
	dir := t.TempDir()
	store, err := db.New(filepath.Join(dir, "uncut.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	if err := store.SetSettings(map[string]string{
		config.KeyDomain:            "node.example.com",
		config.KeyRealityPrivateKey: "test-private",
		config.KeyRealityPublicKey:  "test-public",
	}); err != nil {
		t.Fatal(err)
	}
	if err := setup.SaveTransport(store, transport.Generate()); err != nil {
		t.Fatal(err)
	}
	rel := &stubReloader{}
	opts := setup.DefaultOptions(dir, dir)
	return New(store, opts, rel), store, rel
}

func TestSetDNSValidation(t *testing.T) {
	node, store, rel := newTestNode(t)

	// Invalid AWG DNS must not partially persist dns_upstreams.
	err := node.SetDNS(context.Background(), DNSUpdate{
		SetUpstreams: true,
		Upstreams:    []string{"tls://9.9.9.9"},
		SetAWGDNS:    true,
		AWGDNS:       []string{"not-an-ip"},
	})
	if err == nil {
		t.Fatal("expected error for invalid AWG DNS IP")
	}
	if got, _ := store.GetSetting("dns_upstreams"); got != "" {
		t.Fatalf("expected dns_upstreams untouched on validation error, got %q", got)
	}
	if len(rel.reloads) != 0 {
		t.Fatalf("expected no reload on validation error, got %d", len(rel.reloads))
	}

	// Corefile injection chars must be rejected.
	for _, bad := range []string{"", "tls://9.9.9.9#bad", `tls://9.9.9.9"`, "tls://9.9.9.9,tls://8.8.8.8", "tls://9.9.9.9{"} {
		if err := node.SetDNS(context.Background(), DNSUpdate{SetUpstreams: true, Upstreams: []string{bad}}); err == nil {
			t.Errorf("expected error for invalid upstream %q", bad)
		}
	}

	if err := node.SetDNS(context.Background(), DNSUpdate{
		SetUpstreams: true,
		Upstreams:    []string{" tls://9.9.9.9 ", " tls://8.8.8.8"},
		SetAWGDNS:    true,
		AWGDNS:       []string{"9.9.9.9", " 149.112.112.112 "},
	}); err != nil {
		t.Fatalf("SetDNS failed: %v", err)
	}
	if len(rel.reloads) != 1 {
		t.Fatalf("expected 1 reload, got %d", len(rel.reloads))
	}
	if got, _ := store.GetSetting("dns_upstreams"); got != "tls://9.9.9.9,tls://8.8.8.8" {
		t.Fatalf("unexpected saved dns_upstreams: %q", got)
	}
	if got, _ := store.GetSetting("awg_dns"); got != "9.9.9.9,149.112.112.112" {
		t.Fatalf("unexpected saved awg_dns: %q", got)
	}
}
