package core_test

import (
	"strings"
	"testing"

	"github.com/rawizhere/uncut-core/internal/config"
	"github.com/rawizhere/uncut-core/internal/core"
)

func TestGenerateAmneziaWGConf(t *testing.T) {
	s := config.Settings{
		Domain:             "node.example.com",
		AmneziaWGPubKey:    "serverPubKey==",
		AmneziaWGHeaderKey: "headerKey==",
		AWGPort:            51840,
		AmneziaWGObfs: &config.AWGObfs{
			Jc: 4, Jmin: 40, Jmax: 70,
			S1: 20, S2: 30, S3: 40, S4: 25,
			H1: 100001, H2: 200002, H3: 300003, H4: 400004,
		},
	}
	c := config.Client{
		Name: "router",
		AWG: &config.ClientAWG{
			PrivKey: "clientPrivKey==",
			PubKey:  "clientPubKey==",
			PSK:     "presharedKey==",
			IP:      "10.8.0.2/32",
		},
	}

	got := core.GenerateAmneziaWGConf(c, s)
	for _, want := range []string{
		"[Interface]",
		"PrivateKey = clientPrivKey==",
		"Address = 10.8.0.2/32",
		"DNS = 9.9.9.9, 149.112.112.112",
		"Jc = 4",
		"H4 = 400004",
		"[Peer]",
		"PublicKey = serverPubKey==",
		"PresharedKey = presharedKey==",
		"Endpoint = node.example.com:51840",
		"AllowedIPs = 0.0.0.0/0, ::/0",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("GenerateAmneziaWGConf missing %q:\n%s", want, got)
		}
	}

	if empty := core.GenerateAmneziaWGConf(config.Client{Name: "nokey"}, s); empty != "" {
		t.Errorf("expected empty conf for client without AWG private key, got %q", empty)
	}

	s.AWGDNS = []string{"1.1.1.1", "8.8.8.8"}
	if custom := core.GenerateAmneziaWGConf(c, s); !strings.Contains(custom, "DNS = 1.1.1.1, 8.8.8.8\n") {
		t.Errorf("expected custom AWG DNS in conf:\n%s", custom)
	}
}
