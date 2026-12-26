// Package transport holds the concrete transport facts on the wire: random paths, gRPC name, reality SNI. Generated once, replaced only by rotation.
package transport

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"regexp"
	"strings"
)

// HashToken marks the per-client token inside the subscription path; generation data, never editable.
const HashToken = "{hash}"

// SubHashPattern matches the subscription token: 16 random bytes, so 32 hex digits.
const SubHashPattern = "[a-f0-9]{32}"

// IsValidSubHash reports whether token is a 32-character lowercase hex string.
func IsValidSubHash(token string) bool {
	if len(token) != 32 {
		return false
	}
	for i := 0; i < len(token); i++ {
		c := token[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// ValidateHostname checks that host is a strict multi-label DNS hostname safe for nginx and sing-box.
func ValidateHostname(host string) error {
	if host == "" || len(host) > 253 {
		return fmt.Errorf("invalid hostname %q", host)
	}
	labels := strings.Split(host, ".")
	if len(labels) < 2 {
		return fmt.Errorf("hostname %q must be a fully qualified domain name", host)
	}
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 {
			return fmt.Errorf("invalid hostname %q", host)
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return fmt.Errorf("invalid hostname %q", host)
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			valid := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-'
			if !valid {
				return fmt.Errorf("hostname %q contains forbidden character %q", host, c)
			}
		}
	}
	tld := labels[len(labels)-1]
	allDigits := true
	for i := 0; i < len(tld); i++ {
		if tld[i] < '0' || tld[i] > '9' {
			allDigits = false
			break
		}
	}
	if allDigits {
		return fmt.Errorf("hostname %q cannot end with a numeric label", host)
	}
	return nil
}

// Transport is the node's stored transport: concrete strings, not templates.
type Transport struct {
	GRPC    string `json:"grpc,omitempty"`
	XHTTP   string `json:"xhttp,omitempty"`
	WS      string `json:"ws,omitempty"`
	Upgrade string `json:"upgrade,omitempty"`
	// Sub is a generated wrapper around HashToken, e.g. "/a1b2.../{hash}.bin".
	Sub string `json:"sub,omitempty"`
	// RealityServerName is the public SNI the reality handshake masquerades as; empty means the node's own domain.
	RealityServerName string `json:"realityServerName,omitempty"`
}

// Generate returns transport facts with freshly random paths, once per node.
func Generate() *Transport {
	return &Transport{
		RealityServerName: "",
		GRPC:              rand.Text(),
		XHTTP:             "/" + rand.Text(),
		WS:                "/" + rand.Text(),
		Upgrade:           "/" + rand.Text(),
		Sub:               "/" + rand.Text() + "/" + HashToken + ".bin",
	}
}

func (t *Transport) SubPath(hash string) string {
	return strings.ReplaceAll(t.Sub, HashToken, safe(hash))
}

func (t *Transport) SubURL(domain, hash string) string {
	return "https://" + domain + t.SubPath(hash)
}

// SubLocation renders the nginx location that matches any per-client hash inside the stored subscription wrapper.
func (t *Transport) SubLocation() string {
	prefix, suffix, found := strings.Cut(t.Sub, HashToken)
	if !found {
		return "^" + regexp.QuoteMeta(t.Sub) + "$"
	}
	return "^" + regexp.QuoteMeta(prefix) + "(" + SubHashPattern + ")" + regexp.QuoteMeta(suffix) + "$"
}

// DoHPath is the private DoH endpoint: the same random prefix the subscription wrapper uses, so one secret guards both.
func (t *Transport) DoHPath() string {
	prefix, _, _ := strings.Cut(t.Sub, HashToken)
	return strings.TrimSuffix(prefix, "/") + "/dns-query"
}

// Rev fingerprints paths, gRPC service name, and SNI, covering every field inside client links.
func (t *Transport) Rev() string {
	parts := []string{t.XHTTP, t.WS, t.Upgrade, t.Sub, t.GRPC, t.RealityServerName}
	sum := sha256.Sum256([]byte(strings.Join(parts, "\n")))
	return hex.EncodeToString(sum[:])[:8]
}

// Validate checks the operator-supplied reality SNI hostname.
func (t *Transport) Validate() error {
	if t != nil && t.RealityServerName != "" {
		if err := ValidateHostname(t.RealityServerName); err != nil {
			return fmt.Errorf("realityServerName: %w", err)
		}
	}
	return nil
}

// safe keeps stray characters in a hash out of nginx directives.
func safe(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '_', r == '.':
			return r
		default:
			return -1
		}
	}, s)
}
