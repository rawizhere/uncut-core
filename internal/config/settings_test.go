package config

import (
	"encoding/json"
	"path/filepath"
	"testing"

	"github.com/rawizhere/uncut-core/internal/transport"
)

func TestParseSettingsAndBoolCompat(t *testing.T) {
	trBytes, err := json.Marshal(transport.Generate())
	if err != nil {
		t.Fatal(err)
	}

	s, err := ParseSettings(map[string]string{
		KeyDomain:           "node.example.com",
		KeyTransport:        string(trBytes),
		KeyWebProxyDisabled: "true",
		KeyDoHDisabled:      "1",
		KeyTelegramRoute:    "1",
		KeyTLSPort:          "8443",
		KeyAWGPort:          "51820",
	}, "debug")
	if err != nil {
		t.Fatalf("ParseSettings: %v", err)
	}
	if s.WebProxyEnabled() || s.DoHEnabled() || !s.TelegramRoute {
		t.Fatalf("unexpected bool flags: wp=%v doh=%v tg=%v", s.WebProxyEnabled(), s.DoHEnabled(), s.TelegramRoute)
	}
	if s.ExternalTLSPort() != 8443 || s.AmneziaWGPort() != 51820 || s.LogLevel != "debug" {
		t.Fatalf("unexpected decoded settings: tls=%d awg=%d log=%q", s.TLSPort, s.AWGPort, s.LogLevel)
	}
	if FormatBool(true) != "1" || FormatBool(false) != "" {
		t.Fatalf("unexpected FormatBool output")
	}
	if !ParseBool("true") || !ParseBool("1") || ParseBool("") || ParseBool("0") {
		t.Fatalf("unexpected ParseBool results")
	}
}

func TestValidateSNIPair(t *testing.T) {
	if err := ValidateSNIPair("node.example.com", "www.samsung.com", "www.apple.com"); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if err := ValidateSNIPair("node.example.com", "www.samsung.com", "node.example.com"); err == nil {
		t.Fatal("expected collision with node domain")
	}
	if err := ValidateSNIPair("node.example.com", "www.samsung.com", "WWW.SAMSUNG.COM"); err == nil {
		t.Fatal("expected collision with reality SNI")
	}
	if err := ValidateSNIPair("node.example.com", "www.samsung.com", ""); err != nil {
		t.Fatalf("empty mtproto domain should pass: %v", err)
	}
}

func TestHostApplyCommand(t *testing.T) {
	if got := HostApplyCommand(Settings{}); got != "deployments/host.sh" {
		t.Fatalf("default cmd = %q", got)
	}
	got := HostApplyCommand(Settings{
		Hysteria2HopPorts: "30000:40000",
		AWGPort:           51820,
		TLSPort:           8443,
	})
	want := "HOP=30000:40000 AWGPORT=51820 TLSPORT=8443 deployments/host.sh"
	if got != want {
		t.Fatalf("HostApplyCommand = %q, want %q", got, want)
	}
}

func TestCertPaths(t *testing.T) {
	crt, key := CertPaths("/opt/sing-box", "example.com")
	if crt != filepath.Join("/opt/sing-box", "certs", "certificates", "example.com.crt") {
		t.Fatalf("unexpected cert path: %q", crt)
	}
	if key != filepath.Join("/opt/sing-box", "certs", "certificates", "example.com.key") {
		t.Fatalf("unexpected key path: %q", key)
	}
}
