package nodeops

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"time"

	"github.com/rawizhere/uncut-core/internal/config"
	"github.com/rawizhere/uncut-core/internal/setup"
)

// registerWARP creates a Cloudflare WARP device and returns the WireGuard account sing-box needs.
func registerWARP(ctx context.Context) (config.WARPAccount, error) {
	priv, pub, err := setup.RandomWGKeyPair()
	if err != nil {
		return config.WARPAccount{}, err
	}
	body, _ := json.Marshal(map[string]string{
		"key": pub, "install_id": "", "fcm_token": "", "model": "PC", "serial_number": "", "locale": "en_US",
		"tos": time.Now().UTC().Format(time.RFC3339),
	})
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://api.cloudflareclient.com/v0a2158/reg", bytes.NewReader(body))
	if err != nil {
		return config.WARPAccount{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("CF-Client-Version", "a-6.11-2223")
	req.Header.Set("User-Agent", "okhttp/3.12.1")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return config.WARPAccount{}, fmt.Errorf("register warp: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return config.WARPAccount{}, fmt.Errorf("register warp: %s", resp.Status)
	}
	var reg struct {
		Config struct {
			Peers []struct {
				PublicKey string `json:"public_key"`
			} `json:"peers"`
			Interface struct {
				Addresses struct{ V4, V6 string } `json:"addresses"`
			} `json:"interface"`
		} `json:"config"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&reg); err != nil {
		return config.WARPAccount{}, fmt.Errorf("decode warp registration: %w", err)
	}
	c := reg.Config
	if len(c.Peers) == 0 || c.Interface.Addresses.V4 == "" || c.Interface.Addresses.V6 == "" {
		return config.WARPAccount{}, fmt.Errorf("warp registration incomplete")
	}
	return config.WARPAccount{
		PrivateKey:    priv,
		PeerPublicKey: c.Peers[0].PublicKey,
		Address:       []string{c.Interface.Addresses.V4 + "/32", c.Interface.Addresses.V6 + "/128"},
	}, nil
}
