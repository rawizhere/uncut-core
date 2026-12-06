package core

import (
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

// X25519KeyPair returns a clamped curve25519 private key and its public key: WireGuard and Reality keys.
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

// randomWGKeyPair is X25519KeyPair in std base64, like wireguard tooling.
func randomWGKeyPair() (string, string, error) {
	priv, pub, err := X25519KeyPair()
	if err != nil {
		return "", "", err
	}
	return base64.StdEncoding.EncodeToString(priv), base64.StdEncoding.EncodeToString(pub), nil
}

// RandomAWGSecret returns 32 random bytes as std base64: preshared keys and header protection keys.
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

// RandomAWGObfs generates per-node randomized AmneziaWG obfuscation parameters avoiding default WireGuard H1..H4 (1..4).
func RandomAWGObfs() config.AWGObfs {
	s1 := randIntRange(15, 64)
	s2 := randIntRange(15, 64)
	for s1+56 == s2 {
		s2 = randIntRange(15, 64)
	}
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
	priv, _ := store.GetSetting("awg_private_key")
	pub, _ := store.GetSetting("awg_public_key")
	header, _ := store.GetSetting("awg_header_protection_key")
	obfsRaw, _ := store.GetSetting("awg_obfs")

	updates := map[string]string{}
	if priv == "" || pub == "" || header == "" {
		var err error
		priv, pub, err = randomWGKeyPair()
		if err != nil {
			return err
		}
		updates["awg_private_key"] = priv
		updates["awg_public_key"] = pub
		updates["awg_header_protection_key"] = RandomAWGSecret()
	}
	if obfsRaw == "" {
		b, _ := json.Marshal(RandomAWGObfs())
		updates["awg_obfs"] = string(b)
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

// BackfillClientAWG gives every client without AmneziaWG material a key pair, a PSK and the next free 10.8.0.x/32 address.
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
		// A peer with only a public key was seeded from outside: its private key lives with the client, keep it.
		if c.AWG.PubKey == "" {
			priv, pub, err := randomWGKeyPair()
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
		if err := store.AddClient(*c); err != nil {
			return fmt.Errorf("backfill awg keys for %s: %w", c.Name, err)
		}
		slog.Info("Generated AmneziaWG peer keys", "client", c.Name, "address", c.AWG.IP)
	}
	return nil
}

// nextAWGAddress picks the smallest free host address under the server's .1, up to .254.
func nextAWGAddress(used map[string]bool) (string, error) {
	for n := 2; n < 255; n++ {
		ip := fmt.Sprintf("10.8.0.%d/32", n)
		if !used[ip] {
			return ip, nil
		}
	}
	return "", fmt.Errorf("no free address in %s", "10.8.0.0/24")
}
