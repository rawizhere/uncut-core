package config

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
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

func TestParseSettingsMalformed(t *testing.T) {
	trBytes, _ := json.Marshal(transport.Generate())
	base := func() map[string]string {
		return map[string]string{
			KeyDomain:    "node.example.com",
			KeyTransport: string(trBytes),
		}
	}

	for _, tc := range []struct {
		key, val string
	}{
		{KeyAWGObfs, "{bad-json"},
		{KeyAWGPort, "not-a-port"},
		{KeyTLSPort, "not-a-port"},
	} {
		vals := base()
		vals[tc.key] = tc.val
		if _, err := ParseSettings(vals, "warn"); err == nil {
			t.Errorf("ParseSettings(%s=%q) succeeded, want error", tc.key, tc.val)
		}
	}
}

func TestEffectiveProtocols(t *testing.T) {
	server := []string{string(ProtoVLESSReality), string(ProtoHysteria2)}

	inherit := EffectiveProtocols(Client{}, server)
	if !slices.Equal(inherit, server) {
		t.Fatalf("inherit = %v, want %v", inherit, server)
	}

	explicit := EffectiveProtocols(Client{
		ProtocolsExplicit: true,
		Protocols:         []string{string(ProtoHysteria2), string(ProtoVLESSWS)},
	}, server)
	if !slices.Equal(explicit, []string{string(ProtoHysteria2)}) {
		t.Fatalf("explicit = %v, want [hysteria2]", explicit)
	}

	explicitEmpty := EffectiveProtocols(Client{ProtocolsExplicit: true}, server)
	if len(explicitEmpty) != 0 {
		t.Fatalf("explicit empty = %v, want empty (fail closed)", explicitEmpty)
	}

	disabled := EffectiveProtocols(Client{Disabled: true}, server)
	if len(disabled) != 0 {
		t.Fatalf("disabled = %v, want empty", disabled)
	}
}

func TestValidateHostname(t *testing.T) {
	for _, ok := range []string{"node.example.com", "www.samsung.com", "a-1.b-2.org"} {
		if err := ValidateHostname(ok); err != nil {
			t.Errorf("ValidateHostname(%q) = %v, want nil", ok, err)
		}
	}
	for _, bad := range []string{"", "localhost", "a..b.com", "-a.com", "a.com-", "bad{host}.com", "bad#host.com", "bad host.com", "1.2.3.4", "a.com\n"} {
		if err := ValidateHostname(bad); err == nil {
			t.Errorf("ValidateHostname(%q) = nil, want error", bad)
		}
	}
}

func TestValidateSNIPair(t *testing.T) {
	if err := ValidateSNIPair("node.example.com", "www.samsung.com", "www.apple.com"); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if err := ValidateSNIPair("node.example.com", "node.example.com", ""); err == nil {
		t.Fatal("expected collision when reality SNI equals node domain")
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

func TestParseAndValidateHopPortsDefaultAWG(t *testing.T) {
	if _, err := ParseAndValidateHopPorts("40000:50000", 0); err == nil {
		t.Fatal("expected overlap error with default AWG port 45820 when awgPort == 0")
	}
	got, err := ParseAndValidateHopPorts("20000:30000", 0)
	if err != nil || got != "20000:30000" {
		t.Fatalf("ParseAndValidateHopPorts = %q, %v; want 20000:30000", got, err)
	}
}

func TestProtocolPort(t *testing.T) {
	if p, ok := ProtocolPort(string(ProtoVLESSReality)); !ok || p != Ports.Reality {
		t.Fatalf("ProtocolPort(reality) = %d, %v", p, ok)
	}
	if _, ok := ProtocolPort(string(ProtoHysteria2)); ok {
		t.Fatal("ProtocolPort(hysteria2) should be false")
	}
}

func TestWriteFileAtomic(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "test.conf")
	if err := WriteFileAtomic(p, []byte("v1"), 0o600); err != nil {
		t.Fatalf("WriteFileAtomic: %v", err)
	}
	if err := WriteFileAtomicNoSync(p, []byte("v2"), 0o640); err != nil {
		t.Fatalf("WriteFileAtomicNoSync: %v", err)
	}
	got, err := os.ReadFile(p)
	if err != nil || string(got) != "v2" {
		t.Fatalf("ReadFile = %q, %v; want v2", got, err)
	}
	info, err := os.Stat(p)
	if err != nil || info.Mode().Perm() != 0o640 {
		t.Fatalf("mode = %o, err = %v; want 0640", info.Mode().Perm(), err)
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
