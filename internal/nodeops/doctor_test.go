package nodeops

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/rawizhere/uncut-core/internal/config"
	"github.com/rawizhere/uncut-core/internal/links"
	"github.com/rawizhere/uncut-core/internal/setup"
	"github.com/rawizhere/uncut-core/internal/transport"
)

func httpResp(status int, body []byte) *http.Response {
	return &http.Response{
		StatusCode: status,
		Body:       io.NopCloser(bytes.NewReader(body)),
		Header:     make(http.Header),
	}
}

func TestSubscriptionCheck(t *testing.T) {
	subsDir := t.TempDir()
	s := config.Settings{Transport: transport.Generate(), Domain: "example.org"}
	c := config.Client{Name: "test", SubHash: strings.Repeat("ab", 16)}
	snap := setup.Snapshot{Settings: s, Clients: []config.Client{c}}
	path := filepath.Join(subsDir, c.SubHash)
	for _, data := range []string{"bad", links.GenerateSubscriptionPayload(c, s)} {
		if err := os.WriteFile(path, []byte(data), 0644); err != nil {
			t.Fatal(err)
		}
		if got := checkSubscriptions(snap, subsDir); got.Pass != (data != "bad") {
			t.Fatal(got)
		}
	}
	if err := os.Rename(path, path+"-old"); err != nil {
		t.Fatal(err)
	}
	if checkSubscriptions(snap, subsDir).Pass {
		t.Fatal("wrong file with matching count")
	}
}

func TestDoctorEgressProbe(t *testing.T) {
	ctx := context.Background()
	warpSettings := config.Settings{IP: "203.0.113.10", Egress: `{"private_key":"k"}`}

	// Direct mode skips probe.
	if got := (doctorEnv{}).checkEgress(ctx, config.Settings{}); !got.Pass || got.Detail != "direct" {
		t.Fatalf("direct egress: %+v", got)
	}

	// WARP passes with fallback to second 64KB endpoint when first returns 503.
	env := doctorEnv{
		egressDo: func(req *http.Request) (*http.Response, error) {
			switch {
			case strings.Contains(req.URL.Host, "www.cloudflare.com"):
				return httpResp(200, []byte("ip=104.28.1.1\ncolo=FRA\nwarp=on\n")), nil
			case strings.Contains(req.URL.Host, "speed.cloudflare.com"):
				return httpResp(503, nil), nil
			default:
				return httpResp(206, bytes.Repeat([]byte("a"), 65536)), nil
			}
		},
	}
	if got := env.checkEgress(ctx, warpSettings); !got.Pass || !strings.Contains(got.Detail, "104.28.1.1") {
		t.Fatalf("expected WARP pass via fallback, got %+v", got)
	}

	// IP leak detected when exit IP matches node IP.
	leakEnv := doctorEnv{
		egressDo: func(_ *http.Request) (*http.Response, error) {
			return httpResp(200, []byte("ip=203.0.113.10\ncolo=FRA\nwarp=on\n")), nil
		},
	}
	if got := leakEnv.checkEgress(ctx, warpSettings); got.Pass || !strings.Contains(got.Detail, "own address") {
		t.Fatalf("expected IP leak failure, got %+v", got)
	}

	// 64KB stall fails cleanly.
	stallEnv := doctorEnv{
		egressDo: func(req *http.Request) (*http.Response, error) {
			if strings.Contains(req.URL.Host, "www.cloudflare.com") {
				return httpResp(200, []byte("ip=104.28.1.1\ncolo=FRA\nwarp=on\n")), nil
			}
			return httpResp(200, bytes.Repeat([]byte("a"), 16384)), nil
		},
	}
	if got := stallEnv.checkEgress(ctx, warpSettings); got.Pass || !strings.Contains(got.Detail, "stalled at 16384") {
		t.Fatalf("expected stall failure, got %+v", got)
	}
}

func TestDoctorHostChecks(t *testing.T) {
	ctx := context.Background()
	files := map[string]string{
		"/proc/net/udp6":                            "sl local_address\n0: 00000000000000000000000000000000:01BB 0000\n",
		"/proc/sys/net/core/rmem_max":               "16777216\n",
		"/proc/sys/net/core/wmem_max":               "212992\n",
		"/proc/sys/net/ipv4/tcp_congestion_control": "bbr\n",
		"/proc/swaps":                               "Filename Type Size Used Priority\n/swapfile file 1048576 0 -2\n",
	}
	env := doctorEnv{
		readFile: func(path string) ([]byte, error) {
			if data, ok := files[path]; ok {
				return []byte(data), nil
			}
			return nil, os.ErrNotExist
		},
		lookupIP: func(_ context.Context, network, _ string) ([]net.IP, error) {
			if network == "ip6" {
				return []net.IP{net.ParseIP("2001:db8::1")}, nil
			}
			return []net.IP{net.ParseIP("203.0.113.10")}, nil
		},
		interfaceAddrs: func() ([]net.Addr, error) {
			_, ipnet, _ := net.ParseCIDR("2001:db8::2/64")
			return []net.Addr{ipnet}, nil
		},
		dialTCP: func(string, time.Duration) error { return nil },
		httpDo: func(req *http.Request) (*http.Response, error) {
			if strings.HasSuffix(req.URL.Path, "/healthz") {
				return httpResp(200, []byte(`{"processes":{"nginx":true,"sing-box":true}}`)), nil
			}
			return httpResp(404, nil), nil
		},
		checkConfigs: func(context.Context, setup.Options) error { return nil },
		checkBridge:  func(context.Context, string, string) error { return nil },
		checkBackend: func(context.Context, string) error { return nil },
	}

	// Dual-stack UDP 443 (0x01BB) in /proc/net/udp6.
	udp := env.udpPorts()
	if !udp[443] || udp[45820] {
		t.Fatalf("unexpected UDP ports: %v", udp)
	}

	// Kernel buffers: rmem passes, wmem fails, bbr passes.
	kChecks := env.checkKernelNetwork()
	if len(kChecks) != 3 || !kChecks[0].Pass || kChecks[1].Pass || !kChecks[2].Pass {
		t.Fatalf("unexpected kernel checks: %+v", kChecks)
	}

	// Swap passes.
	if got := env.checkSwap(); !got.Pass {
		t.Fatalf("expected swap pass, got %+v", got)
	}

	// DNS: AAAA mismatch fails, IPv4 pinned match passes.
	dnsChecks := env.checkDNS(ctx, config.Settings{Domain: "node.example.com", IP: "203.0.113.10"})
	if len(dnsChecks) != 2 || dnsChecks[0].Pass || !dnsChecks[1].Pass {
		t.Fatalf("unexpected DNS checks: %+v", dnsChecks)
	}

	// Every record counts: one stale A answer or an empty answer fails.
	for _, answer := range [][]net.IP{{}, {net.ParseIP("203.0.113.10"), net.ParseIP("198.51.100.1")}} {
		env.lookupIP = func(_ context.Context, network, _ string) ([]net.IP, error) {
			if network == "ip6" {
				return nil, nil
			}
			return answer, nil
		}
		if got := env.checkDNS(ctx, config.Settings{Domain: "node.example.com", IP: "203.0.113.10"}); len(got) != 1 || got[0].Pass {
			t.Fatalf("answer %v: %+v", answer, got)
		}
	}

	// Daemon & Hysteria masquerade pass.
	if got := env.checkDaemon(ctx); !got.Pass {
		t.Fatalf("expected daemon pass: %+v", got)
	}
	hy2Settings := config.Settings{Protocols: []string{string(config.ProtoHysteria2)}}
	if got := env.checkHysteriaMasquerade(ctx, hy2Settings); !got.Pass {
		t.Fatalf("expected masquerade pass: %+v", got)
	}

	// Bridge failure reports fix.
	env.checkBackend = func(context.Context, string) error { return errors.New("refused") }
	if got := env.runCheckBridge(ctx, config.Settings{Domain: "node.example.com", WebProxySecret: "sec"}); got.Pass {
		t.Fatalf("expected bridge failure when backend down: %+v", got)
	}

	// checkPorts skips 443/udp when Hysteria2 is disabled and checks it when enabled.
	if got := env.checkPorts(config.Settings{Protocols: []string{string(config.ProtoVLESSWS)}}, udp); len(got) != 2 {
		t.Fatalf("expected 2 TCP port checks without hysteria2, got %+v", got)
	}
	if got := env.checkPorts(hy2Settings, udp); len(got) != 3 || !got[2].Pass {
		t.Fatalf("expected 3 port checks with hysteria2, got %+v", got)
	}

	// Malformed or empty /healthz must fail.
	badDaemonEnv := doctorEnv{httpDo: func(*http.Request) (*http.Response, error) { return httpResp(200, []byte(`{}`)), nil }}
	if got := badDaemonEnv.checkDaemon(ctx); got.Pass {
		t.Fatalf("expected failure for empty processes map, got %+v", got)
	}
}
