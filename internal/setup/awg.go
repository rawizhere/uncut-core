package setup

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log/slog"
	"math/big"

	"github.com/rawizhere/uncut-core/internal/config"
	"github.com/rawizhere/uncut-core/internal/db"
	"golang.org/x/crypto/curve25519"
)

// X25519KeyPair returns a clamped curve25519 private key and its public key.
func X25519KeyPair() (priv, pub []byte, err error) {
	priv = make([]byte, 32)
	if _, err := rand.Read(priv); err != nil {
		return nil, nil, fmt.Errorf("read random key material: %w", err)
	}
	priv[0] &= 248
	priv[31] &= 127
	priv[31] |= 64
	pub, err = curve25519.X25519(priv, curve25519.Basepoint)
	if err != nil {
		return nil, nil, fmt.Errorf("derive public key: %w", err)
	}
	return priv, pub, nil
}

// RandomWGKeyPair returns a WireGuard curve25519 key pair in standard base64.
func RandomWGKeyPair() (string, string, error) {
	priv, pub, err := X25519KeyPair()
	if err != nil {
		return "", "", err
	}
	return base64.StdEncoding.EncodeToString(priv), base64.StdEncoding.EncodeToString(pub), nil
}

// RandomAWGSecret returns 32 random bytes in standard base64 for PSKs and header protection keys.
func RandomAWGSecret() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return base64.StdEncoding.EncodeToString(b)
}

func randIntRange(minVal, maxVal int) int {
	n, err := rand.Int(rand.Reader, big.NewInt(int64(maxVal-minVal+1)))
	if err != nil {
		return minVal
	}
	return minVal + int(n.Int64())
}

// RandomAWGObfs generates per-node randomized AmneziaWG obfuscation parameters avoiding WireGuard H1..H4 defaults.
func RandomAWGObfs() config.AWGObfs {
	s1 := randIntRange(15, 64)
	s2 := randIntRange(15, 64)

	h := make([]int, 0, 4)
	for len(h) < 4 {
		v := randIntRange(100000, 2147483647)
		dup := false
		for _, existing := range h {
			if existing == v {
				dup = true
				break
			}
		}
		if !dup {
			h = append(h, v)
		}
	}
	jmin := randIntRange(30, 50)
	jmax := randIntRange(jmin+20, 90)
	return config.AWGObfs{
		Jc:   randIntRange(3, 6),
		Jmin: jmin,
		Jmax: jmax,
		S1:   s1,
		S2:   s2,
		S3:   randIntRange(15, 64),
		S4:   randIntRange(15, 32),
		H1:   h[0],
		H2:   h[1],
		H3:   h[2],
		H4:   h[3],
	}
}

// EnsureAWGServerKeys generates the AmneziaWG server pair, header protection key, and per-node obfuscation parameters once.
func EnsureAWGServerKeys(store *db.Store) error {
	values, err := store.Settings()
	if err != nil {
		return err
	}
	priv, pub := values[config.KeyAWGPrivateKey], values[config.KeyAWGPublicKey]
	header, obfsRaw := values[config.KeyAWGHeaderKey], values[config.KeyAWGObfs]
	updates := map[string]string{}
	if (priv == "") != (pub == "") {
		return fmt.Errorf("incomplete AWG key pair")
	}
	if priv == "" {
		var err error
		priv, pub, err = RandomWGKeyPair()
		if err != nil {
			return err
		}
		updates[config.KeyAWGPrivateKey] = priv
		updates[config.KeyAWGPublicKey] = pub
	}
	if header == "" {
		updates[config.KeyAWGHeaderKey] = RandomAWGSecret()
	}
	if obfsRaw == "" {
		b, _ := json.Marshal(RandomAWGObfs())
		updates[config.KeyAWGObfs] = string(b)
	}
	if len(updates) == 0 {
		return nil
	}
	if err := store.SetSettings(updates); err != nil {
		return fmt.Errorf("save amneziawg server keys: %w", err)
	}
	slog.Info("Generated AmneziaWG server parameters")
	return nil
}

// BackfillClientAWG assigns a key pair, PSK, and next free 10.8.0.x/32 address to clients missing AWG material.
func BackfillClientAWG(store *db.Store) error {
	clients, err := store.GetClients()
	if err != nil {
		return fmt.Errorf("fetch clients: %w", err)
	}
	used := usedAWGAddresses(clients)
	for i := range clients {
		c := &clients[i]
		if c.AWG != nil && c.AWG.PubKey != "" && c.AWG.PSK != "" && c.AWG.IP != "" {
			continue
		}
		if c.AWG == nil {
			c.AWG = &config.ClientAWG{}
		}
		if c.AWG.PubKey == "" {
			priv, pub, err := RandomWGKeyPair()
			if err != nil {
				return err
			}
			c.AWG.PrivKey, c.AWG.PubKey = priv, pub
		}
		if c.AWG.PSK == "" {
			c.AWG.PSK = RandomAWGSecret()
		}
		if c.AWG.IP == "" {
			ip, err := nextAWGAddress(used)
			if err != nil {
				return err
			}
			c.AWG.IP = ip
			used[ip] = true
		}
		if _, err := store.MutateClient(context.Background(), c.UUID, func(current *config.Client) error { current.AWG = c.AWG; return nil }); err != nil {
			return fmt.Errorf("backfill awg keys for %s: %w", c.Name, err)
		}
		slog.Info("Generated AmneziaWG peer keys", "client", c.Name, "address", c.AWG.IP)
	}
	return nil
}

func nextAWGAddress(used map[string]bool) (string, error) {
	for n := 2; n < 255; n++ {
		ip := fmt.Sprintf("10.8.0.%d/32", n)
		if !used[ip] {
			return ip, nil
		}
	}
	return "", fmt.Errorf("no free address in %s", "10.8.0.0/24")
}
