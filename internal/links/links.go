// Package links renders all client-facing URLs, subscriptions, configs, and QR codes.
package links

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"strings"

	"github.com/rawizhere/uncut-core/internal/config"
)

// DoHURL returns the node's private DoH endpoint URL, or empty when DoH is disabled.
func DoHURL(s config.Settings) string {
	if !s.DoHEnabled() || s.Transport == nil {
		return ""
	}
	return "https://" + s.HTTPSHost() + s.Transport.DoHPath()
}

// DeriveCapability: HMAC-SHA256(domain, secret); unparseable secret yields "".
func DeriveCapability(domain, secretHex string) string {
	decoded, err := hex.DecodeString(strings.TrimSpace(secretHex))
	if err != nil {
		return ""
	}
	mac := hmac.New(sha256.New, decoded)
	_, _ = mac.Write([]byte("tdesktop-web-proxy-bridge-v1\n" + strings.ToLower(domain)))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

// BridgeURL: https + the node's domain (with :port when non-443) + a capability only its secret produces.
func BridgeURL(domain string, port int, secretHex string) string {
	cap := DeriveCapability(domain, secretHex)
	if cap == "" {
		return ""
	}
	if port > 0 && port != 443 {
		return fmt.Sprintf("https://%s:%d/?bridge=%s", domain, port, cap)
	}
	return fmt.Sprintf("https://%s/?bridge=%s", domain, cap)
}

// MTProtoFakeTLSSecret: the ee tag (TLS transport, random padding) + raw 16-byte secret + hex of the impersonated domain.
func MTProtoFakeTLSSecret(raw, tlsDomain string) string {
	return "ee" + raw + hex.EncodeToString([]byte(tlsDomain))
}

// TMeProxyURL is the t.me frontend form of the FakeTLS proxy link.
func TMeProxyURL(fqdn string, port int, secret string) string {
	if port <= 0 {
		port = 443
	}
	return fmt.Sprintf("https://t.me/proxy?server=%s&port=%d&secret=%s", fqdn, port, secret)
}

// WebProxyURL is the tg://webproxy link for the tproxy bridge; the client derives the bridge capability locally from the secret.
// Secret form: raw 16-byte hex. The Android WEB Proxy field rejects the 0x70-marked base64 form (it validates exactly 16 bytes); hex works everywhere.
func WebProxyURL(domain string, port int, rawHex string) string {
	secret := strings.ToLower(strings.TrimSpace(rawHex))
	if _, err := hex.DecodeString(secret); err != nil || len(secret) != 32 {
		return ""
	}
	if port <= 0 {
		port = 443
	}
	return fmt.Sprintf("tg://webproxy?server=%s&port=%d&secret=%s", domain, port, secret)
}
