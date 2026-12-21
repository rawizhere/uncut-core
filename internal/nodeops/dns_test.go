package nodeops

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/rawizhere/uncut-core/internal/db"
)

func TestSetDNSValidation(t *testing.T) {
	store, err := db.New(filepath.Join(t.TempDir(), "uncut.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()

	// Invalid AWG DNS must not partially persist dns_upstreams.
	err = SetDNS(context.Background(), store, DNSUpdate{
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

	// Corefile injection chars must be rejected.
	for _, bad := range []string{"", "tls://9.9.9.9#bad", `tls://9.9.9.9"`, "tls://9.9.9.9,tls://8.8.8.8", "tls://9.9.9.9{"} {
		if err := SetDNS(context.Background(), store, DNSUpdate{SetUpstreams: true, Upstreams: []string{bad}}); err == nil {
			t.Errorf("expected error for invalid upstream %q", bad)
		}
	}

	// Leading/trailing whitespace is trimmed; SetDNS returns reload error (no daemon in test) after saving.
	_ = SetDNS(context.Background(), store, DNSUpdate{
		SetUpstreams: true,
		Upstreams:    []string{" tls://9.9.9.9 ", " tls://8.8.8.8"},
		SetAWGDNS:    true,
		AWGDNS:       []string{"9.9.9.9", " 149.112.112.112 "},
	})
	if got, _ := store.GetSetting("dns_upstreams"); got != "tls://9.9.9.9,tls://8.8.8.8" {
		t.Fatalf("unexpected saved dns_upstreams: %q", got)
	}
	if got, _ := store.GetSetting("awg_dns"); got != "9.9.9.9,149.112.112.112" {
		t.Fatalf("unexpected saved awg_dns: %q", got)
	}
}
