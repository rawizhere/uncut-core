package transport

import (
	"regexp"
	"strings"
	"testing"
)

func TestIsValidSubHash(t *testing.T) {
	if !IsValidSubHash("0123456789abcdef0123456789abcdef") {
		t.Fatal("expected valid 32-hex token")
	}
	for _, bad := range []string{
		"",
		"0123456789abcdef0123456789abcde",
		"0123456789abcdef0123456789abcdef0",
		"0123456789ABCDEF0123456789ABCDEF",
		"0123456789abcdef0123456789abcdeg",
		"../etc/passwd0000000000000000000",
	} {
		if IsValidSubHash(bad) {
			t.Errorf("IsValidSubHash(%q) = true, want false", bad)
		}
	}
}

func TestTransportValidate(t *testing.T) {
	tr := Generate()
	if err := tr.Validate(); err != nil {
		t.Fatalf("empty RealityServerName should pass: %v", err)
	}
	tr.RealityServerName = "www.samsung.com"
	if err := tr.Validate(); err != nil {
		t.Fatalf("valid SNI should pass: %v", err)
	}
	for _, bad := range []string{"bad{sni}.com", "bad#sni.com", "bad sni.com", "bad;sni.com", "bad\x00.com", "localhost"} {
		tr.RealityServerName = bad
		if err := tr.Validate(); err == nil {
			t.Errorf("Validate(%q) = nil, want error", bad)
		}
	}
}

func TestSubLocationDoHPathAndRev(t *testing.T) {
	tr := Generate()
	re := regexp.MustCompile(tr.SubLocation())
	hash := "0123456789abcdef0123456789abcdef"
	subPath := tr.SubPath(hash)
	m := re.FindStringSubmatch(subPath)
	if len(m) != 2 || m[1] != hash {
		t.Fatalf("SubLocation %q did not capture hash from %q: %v", tr.SubLocation(), subPath, m)
	}
	if !strings.HasSuffix(tr.DoHPath(), "/dns-query") {
		t.Fatalf("unexpected DoHPath: %q", tr.DoHPath())
	}
	if len(tr.Rev()) != 8 {
		t.Fatalf("unexpected Rev length: %q", tr.Rev())
	}
}
