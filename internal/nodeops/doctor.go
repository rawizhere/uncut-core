package nodeops

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/rawizhere/uncut-core/internal/acme"
	"github.com/rawizhere/uncut-core/internal/config"
	"github.com/rawizhere/uncut-core/internal/links"
	"github.com/rawizhere/uncut-core/internal/setup"
	"github.com/rawizhere/uncut-core/internal/tproxy"
)

// Check is one doctor probe result; Fix is empty when Pass.
type Check struct {
	Name   string `json:"name"`
	Pass   bool   `json:"pass"`
	Detail string `json:"detail"`
	Fix    string `json:"fix,omitempty"`
}

// doctorEnv is the internal probe seam used by Doctor for production I/O and deterministic tests.
type doctorEnv struct {
	readFile       func(path string) ([]byte, error)
	lookupIP       func(ctx context.Context, network, host string) ([]net.IP, error)
	interfaceAddrs func() ([]net.Addr, error)
	dialTCP        func(addr string, timeout time.Duration) error
	httpDo         func(req *http.Request) (*http.Response, error)
	egressDo       func(req *http.Request) (*http.Response, error)
	checkConfigs   func(ctx context.Context, opts setup.Options) error
	checkBridge    func(ctx context.Context, domain, secret string) error
	checkBackend   func(ctx context.Context, backend string) error
}

func defaultDoctorEnv() doctorEnv {
	httpClient := &http.Client{Timeout: 3 * time.Second}
	proxy := &url.URL{Scheme: "socks5", Host: net.JoinHostPort("127.0.0.1", strconv.Itoa(config.Ports.EgressProbe))}
	egressClient := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{Proxy: http.ProxyURL(proxy)}}
	return doctorEnv{
		readFile:       os.ReadFile,
		lookupIP:       net.DefaultResolver.LookupIP,
		interfaceAddrs: net.InterfaceAddrs,
		dialTCP: func(addr string, timeout time.Duration) error {
			conn, err := net.DialTimeout("tcp", addr, timeout)
			if err != nil {
				return err
			}
			_ = conn.Close()
			return nil
		},
		httpDo:       httpClient.Do,
		egressDo:     egressClient.Do,
		checkConfigs: setup.CheckConfigs,
		checkBridge:  tproxy.CheckBridge,
		checkBackend: tproxy.CheckBackend,
	}
}

// Doctor runs every check possible from inside the container.
func (n *Node) Doctor(ctx context.Context) []Check {
	return n.doctorWithEnv(ctx, defaultDoctorEnv())
}

func (n *Node) doctorWithEnv(ctx context.Context, env doctorEnv) []Check {
	snap, err := setup.ReadSnapshot(ctx, n.store, n.opts)
	if err != nil {
		return []Check{{Name: "settings", Pass: false, Detail: err.Error()}}
	}

	settings := snap.Settings
	checks := []Check{env.checkDaemon(ctx), env.runCheckConfigs(ctx, n.opts)}
	revision := Check{Name: "revision", Pass: snap.Applied(), Detail: "SQLite and TLS files match the last applied revision"}
	if !revision.Pass {
		revision.Detail = "pending changes or missing applied revision"
		revision.Fix = "inspect the daemon logs and retry the rebuild"
	}
	checks = append(checks, revision)
	checks = append(checks, env.checkDNS(ctx, settings)...)
	checks = append(checks, env.checkPorts(settings)...)
	checks = append(checks, checkCertificate(settings, n.opts))
	checks = append(checks, env.checkTransports(settings)...)
	checks = append(checks, env.runCheckBridge(ctx, settings))
	checks = append(checks, env.checkEgress(ctx, settings))
	checks = append(checks, checkSubscriptions(snap, n.opts.SubsDir))
	checks = append(checks, env.checkKernelNetwork()...)
	checks = append(checks, checkHysteriaBandwidth(settings))
	checks = append(checks, env.checkHysteriaMasquerade(ctx, settings))
	checks = append(checks, env.checkSwap())

	return checks
}

func (e doctorEnv) checkDaemon(ctx context.Context) Check {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+DaemonAddr+"/healthz", nil)
	if err != nil {
		return Check{Name: "daemon", Detail: err.Error()}
	}
	resp, err := e.httpDo(req)
	if err != nil {
		return Check{Name: "daemon", Detail: err.Error(), Fix: "restart the container"}
	}
	defer func() { _ = resp.Body.Close() }()
	var health struct {
		Processes map[string]bool `json:"processes"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&health); err != nil {
		return Check{Name: "daemon", Detail: "invalid healthz JSON: " + err.Error(), Fix: "check what is listening on " + DaemonAddr}
	}
	if len(health.Processes) == 0 {
		return Check{Name: "daemon", Detail: "no managed processes reported", Fix: "restart the container"}
	}
	var up, down []string
	for name, ok := range health.Processes {
		if ok {
			up = append(up, name)
		} else {
			down = append(down, name)
		}
	}
	if len(down) > 0 || resp.StatusCode != http.StatusOK {
		slices.Sort(down)
		return Check{Name: "daemon", Detail: "down: " + strings.Join(down, ", "), Fix: "check the process logs in /opt/uncut/data/logs"}
	}
	slices.Sort(up)
	return Check{Name: "daemon", Pass: true, Detail: fmt.Sprintf("%d processes up (%s)", len(up), strings.Join(up, ", "))}
}

func (e doctorEnv) runCheckConfigs(ctx context.Context, opts setup.Options) Check {
	if err := e.checkConfigs(ctx, opts); err != nil {
		return Check{Name: "configs", Detail: err.Error(), Fix: "raw menu: rebuild, then read the daemon logs"}
	}
	return Check{Name: "configs", Pass: true, Detail: "sing-box check and nginx -t pass"}
}

func (e doctorEnv) checkDNS(ctx context.Context, settings config.Settings) []Check {
	domain := settings.Domain
	checks := []Check{}
	if v6, err := e.lookupIP(ctx, "ip6", domain); err == nil && len(v6) > 0 {
		c := Check{Name: "dns aaaa", Detail: domain + " -> " + v6[0].String()}
		addrs, _ := e.interfaceAddrs()
		for _, a := range addrs {
			if n, ok := a.(*net.IPNet); ok && n.IP.Equal(v6[0]) {
				c.Pass = true
			}
		}
		if !c.Pass {
			c.Detail += " is not an address of this host"
			c.Fix = "point the AAAA record at this host's global IPv6 or remove it"
		}
		checks = append(checks, c)
	}
	ips, err := e.lookupIP(ctx, "ip4", domain)
	if err != nil {
		return append(checks, Check{Name: "dns", Detail: domain + ": " + err.Error(), Fix: "check the A record and this host's resolver"})
	}
	resolved := ""
	if len(ips) > 0 {
		resolved = ips[0].String()
	}
	if settings.IP != "" && resolved != "" && settings.IP != resolved {
		return append(checks, Check{Name: "dns", Detail: fmt.Sprintf("%s resolves to %s, pinned IP is %s", domain, resolved, settings.IP),
			Fix: "update the A record or re-run: raw sync-ip"})
	}
	detail := domain + " -> " + resolved
	if settings.IP == "" {
		detail += " (no pinned IP to compare)"
	}
	return append(checks, Check{Name: "dns", Pass: true, Detail: detail})
}

func (e doctorEnv) checkPorts(settings config.Settings) []Check {
	ports := []struct {
		name string
		port string
		udp  bool
	}{{"port 80/tcp", "80", false}, {"port 443/tcp", "443", false}}
	if slices.Contains(config.ResolveProtocols(settings.Protocols), string(config.ProtoHysteria2)) {
		ports = append(ports, struct {
			name string
			port string
			udp  bool
		}{"port 443/udp", "443", true})
	}
	var checks []Check
	for _, p := range ports {
		if p.udp {
			if e.udpListens(p.port) {
				checks = append(checks, Check{Name: p.name, Pass: true, Detail: "listening"})
			} else {
				checks = append(checks, Check{Name: p.name, Pass: false, Detail: "not listening", Fix: "check sing-box and the container restart"})
			}
			continue
		}
		if err := e.dialTCP("127.0.0.1:"+p.port, 2*time.Second); err != nil {
			checks = append(checks, Check{Name: p.name, Pass: false, Detail: err.Error(), Fix: "check nginx inside the container"})
			continue
		}
		checks = append(checks, Check{Name: p.name, Pass: true, Detail: "accepting"})
	}
	return checks
}

func checkCertificate(settings config.Settings, opts setup.Options) Check {
	cert, err := acme.New(settings.Domain, settings.Email, opts.CertsDir(), opts.WebRoot).Certificate()
	if err != nil {
		return Check{Name: "certificate", Pass: false, Detail: "not issued", Fix: "check the DNS A record and that port 80 is reachable; see raw renew-cert"}
	}
	if err := cert.VerifyHostname(settings.Domain); err != nil {
		return Check{Name: "certificate", Detail: err.Error(), Fix: "raw renew-cert"}
	}
	expires := cert.NotAfter
	days := int(time.Until(expires).Hours() / 24)
	if days < 14 {
		return Check{Name: "certificate", Pass: false, Detail: fmt.Sprintf("expires %s, %d days left", expires.Format(time.DateOnly), days), Fix: "raw renew-cert"}
	}
	return Check{Name: "certificate", Pass: true, Detail: fmt.Sprintf("expires %s, %d days left", expires.Format(time.DateOnly), days)}
}

func (e doctorEnv) checkTransports(settings config.Settings) []Check {
	protos := config.ResolveProtocols(settings.Protocols)
	var checks []Check
	for _, proto := range protos {
		port, ok := config.ProtocolPort(proto)
		if !ok {
			continue
		}
		if err := e.dialTCP("127.0.0.1:"+strconv.Itoa(port), 2*time.Second); err != nil {
			checks = append(checks, Check{Name: "transport " + proto, Pass: false, Detail: err.Error(), Fix: "check sing-box logs in /opt/uncut/data/logs"})
			continue
		}
		checks = append(checks, Check{Name: "transport " + proto, Pass: true, Detail: "accepting on 127.0.0.1:" + strconv.Itoa(port)})
	}
	awgPort := strconv.Itoa(settings.AmneziaWGPort())
	if slices.Contains(protos, string(config.ProtoAmneziaWG)) {
		if e.udpListens(awgPort) {
			checks = append(checks, Check{Name: "transport amneziawg", Pass: true, Detail: "udp " + awgPort + " listening"})
		} else {
			checks = append(checks, Check{Name: "transport amneziawg", Pass: false, Detail: "udp " + awgPort + " not listening", Fix: "check sing-box logs"})
		}
	}
	return checks
}

func (e doctorEnv) runCheckBridge(ctx context.Context, settings config.Settings) Check {
	if !settings.WebProxyEnabled() {
		if settings.LocalMTProtoEnabled() {
			if err := e.checkBackend(ctx, settings.WebProxyBackend()); err != nil {
				return Check{Name: "tg bridge", Detail: err.Error(), Fix: "check mtproto-proxy.log"}
			}
			return Check{Name: "tg bridge", Pass: true, Detail: "backend only (exit)"}
		}
		return Check{Name: "tg bridge", Pass: true, Detail: "disabled"}
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if err := e.checkBridge(ctx, settings.Domain, settings.WebProxySecret); err != nil {
		return Check{Name: "tg bridge", Detail: err.Error(), Fix: "check tproxy-server.log"}
	}
	if err := e.checkBackend(ctx, settings.WebProxyBackend()); err != nil {
		fix := "check mtproto-proxy.log"
		if settings.WebProxyCascaded() {
			fix = "check sing-box.log"
		}
		return Check{Name: "tg bridge", Detail: err.Error(), Fix: fix}
	}
	if settings.WebProxyCascaded() {
		return Check{Name: "tg bridge", Pass: true, Detail: "page and cascaded backend answer"}
	}
	return Check{Name: "tg bridge", Pass: true, Detail: "page and backend answer"}
}

func checkSubscriptions(snap setup.Snapshot, dir string) Check {
	fail := Check{Name: "subscriptions", Fix: "inspect the daemon logs and rebuild subscriptions"}
	entries, err := os.ReadDir(dir)
	if err != nil {
		fail.Detail = err.Error()
		return fail
	}
	files := make(map[string]bool)
	for _, entry := range entries {
		if !entry.IsDir() {
			files[entry.Name()] = entry.Type().IsRegular()
		}
	}
	mismatches := 0
	for _, c := range snap.Clients {
		if !files[c.SubHash] {
			mismatches++
			continue
		}
		delete(files, c.SubHash)
		data, err := os.ReadFile(filepath.Join(dir, c.SubHash))
		if err != nil || string(data) != links.GenerateSubscriptionPayload(c, snap.Settings) {
			mismatches++
		}
	}
	if mismatches > 0 || len(files) > 0 {
		fail.Detail = fmt.Sprintf("%d missing or incorrect, %d unexpected", mismatches, len(files))
		return fail
	}
	return Check{Name: "subscriptions", Pass: true, Detail: fmt.Sprintf("%d subscriptions verified", len(snap.Clients))}
}

func (e doctorEnv) udpListens(port string) bool {
	num, err := strconv.Atoi(port)
	if err != nil {
		return false
	}
	hexPort := fmt.Sprintf("%04X", num)
	// Dual-stack sockets bound on :: appear only in /proc/net/udp6.
	for _, f := range []string{"/proc/net/udp", "/proc/net/udp6"} {
		data, err := e.readFile(f)
		if err != nil {
			continue
		}
		for _, line := range strings.Split(string(data), "\n")[1:] {
			fields := strings.Fields(line)
			if len(fields) < 2 {
				continue
			}
			if addr := strings.Split(fields[1], ":"); len(addr) == 2 && addr[1] == hexPort {
				return true
			}
		}
	}
	return false
}

func (e doctorEnv) checkKernelNetwork() []Check {
	var checks []Check

	for _, buf := range []struct {
		name, path string
	}{{"kernel rmem_max", "/proc/sys/net/core/rmem_max"}, {"kernel wmem_max", "/proc/sys/net/core/wmem_max"}} {
		data, err := e.readFile(buf.path)
		if err != nil {
			continue
		}
		val, _ := strconv.Atoi(strings.TrimSpace(string(data)))
		mb := val / 1048576
		if val < 8388608 {
			checks = append(checks, Check{
				Name:   buf.name,
				Pass:   false,
				Detail: fmt.Sprintf("%d bytes (%d MB); below 8 MB the UDP socket buffer drops packets under load", val, mb),
				Fix:    "run deployments/host.sh on host or set sysctl net.core." + strings.TrimPrefix(buf.name, "kernel ") + "=16777216",
			})
			continue
		}
		checks = append(checks, Check{
			Name:   buf.name,
			Pass:   true,
			Detail: fmt.Sprintf("%d bytes (%d MB)", val, mb),
		})
	}

	ccData, err := e.readFile("/proc/sys/net/ipv4/tcp_congestion_control")
	if err == nil {
		cc := strings.TrimSpace(string(ccData))
		if cc != "bbr" {
			checks = append(checks, Check{
				Name:   "tcp congestion",
				Pass:   false,
				Detail: cc + " (bbr recommended for VPN throughput)",
				Fix:    "run deployments/host.sh on host or set sysctl net.ipv4.tcp_congestion_control=bbr",
			})
		} else {
			checks = append(checks, Check{
				Name:   "tcp congestion",
				Pass:   true,
				Detail: "bbr",
			})
		}
	}

	return checks
}

func checkHysteriaBandwidth(settings config.Settings) Check {
	if !slices.Contains(config.ResolveProtocols(settings.Protocols), string(config.ProtoHysteria2)) {
		return Check{Name: "hysteria2 bandwidth", Pass: true, Detail: "hysteria2 disabled"}
	}
	if settings.Hysteria2UpMbps != "" && settings.Hysteria2DownMbps != "" {
		return Check{
			Name:   "hysteria2 bandwidth",
			Pass:   true,
			Detail: fmt.Sprintf("brutal caps: up %s Mbps, down %s Mbps", settings.Hysteria2UpMbps, settings.Hysteria2DownMbps),
		}
	}
	return Check{
		Name:   "hysteria2 bandwidth",
		Pass:   true,
		Detail: "uncapped (BBR fallback)",
	}
}

func (e doctorEnv) checkHysteriaMasquerade(ctx context.Context, settings config.Settings) Check {
	if !slices.Contains(config.ResolveProtocols(settings.Protocols), string(config.ProtoHysteria2)) {
		return Check{Name: "hysteria2 masquerade", Pass: true, Detail: "hysteria2 disabled"}
	}
	if settings.Hysteria2Obfs != "" {
		return Check{Name: "hysteria2 masquerade", Pass: true, Detail: "salamander obfs on, masquerade off"}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, fmt.Sprintf("http://127.0.0.1:%d/", config.Ports.H3Masq), nil)
	if err != nil {
		return Check{Name: "hysteria2 masquerade", Detail: err.Error()}
	}
	resp, err := e.httpDo(req)
	if err != nil {
		return Check{Name: "hysteria2 masquerade", Detail: err.Error(), Fix: "check nginx logs in /opt/uncut/data/logs"}
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusNotFound {
		return Check{Name: "hysteria2 masquerade", Detail: fmt.Sprintf("h3 masquerade backend answered %d, want 404", resp.StatusCode), Fix: "raw menu: rebuild, then read the daemon logs"}
	}
	return Check{Name: "hysteria2 masquerade", Pass: true, Detail: "h3 probes get the same stock 404 as TCP"}
}

func (e doctorEnv) checkSwap() Check {
	data, err := e.readFile("/proc/swaps")
	if err != nil {
		return Check{Name: "swap", Pass: false, Detail: err.Error()}
	}
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	if len(lines) <= 1 {
		return Check{
			Name:   "swap",
			Pass:   false,
			Detail: "no swap configured",
			Fix:    "add a 1-2GB swap file on host to prevent OOM killer on low-RAM VPS",
		}
	}
	return Check{Name: "swap", Pass: true, Detail: fmt.Sprintf("%d active swap partition(s)/file(s)", len(lines)-1)}
}

// checkEgress verifies exit IP and a 64 KB transfer under 2s through egress-probe to catch dead WARP or 16 KB freezes.
func (e doctorEnv) checkEgress(ctx context.Context, settings config.Settings) Check {
	via := "warp"
	switch {
	case settings.Upstream != "":
		via = "upstream"
	case settings.Egress == "":
		return Check{Name: "egress", Pass: true, Detail: "direct"}
	}
	fix := "raw menu: Maintenance, Rebuild & Reload Configs; WARP can ignore handshakes after a sing-box restart until the next reload"
	if via == "upstream" {
		fix = "check the upstream nodes: raw doctor there, and the links in raw set-upstream"
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://www.cloudflare.com/cdn-cgi/trace", nil)
	if err != nil {
		return Check{Name: "egress " + via, Detail: err.Error()}
	}
	resp, err := e.egressDo(req)
	if err != nil {
		return Check{Name: "egress " + via, Detail: err.Error(), Fix: fix}
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	trace := map[string]string{}
	for line := range strings.Lines(string(body)) {
		if k, v, ok := strings.Cut(strings.TrimSpace(line), "="); ok {
			trace[k] = v
		}
	}
	detail := fmt.Sprintf("exits as %s (colo %s, warp=%s)", trace["ip"], trace["colo"], trace["warp"])
	switch {
	case trace["ip"] == "":
		return Check{Name: "egress " + via, Detail: fmt.Sprintf("HTTP %d without a trace", resp.StatusCode), Fix: fix}
	case via == "warp" && trace["warp"] != "on":
		return Check{Name: "egress " + via, Detail: detail, Fix: fix}
	case trace["ip"] == settings.IP:
		return Check{Name: "egress " + via, Detail: detail + ", the node's own address", Fix: fix}
	}
	const probeBytes = 65536
	probes := []struct {
		url      string
		rangeHdr string
	}{
		{url: fmt.Sprintf("https://speed.cloudflare.com/__down?bytes=%d", probeBytes)},
		{url: "https://hel1-speed.hetzner.com/100MB.bin", rangeHdr: fmt.Sprintf("bytes=0-%d", probeBytes-1)},
	}
	var lastFailure string
	for _, probe := range probes {
		start := time.Now()
		pReq, err := http.NewRequestWithContext(ctx, http.MethodGet, probe.url, nil)
		if err != nil {
			return Check{Name: "egress " + via, Detail: err.Error()}
		}
		if probe.rangeHdr != "" {
			pReq.Header.Set("Range", probe.rangeHdr)
		}
		pResp, err := e.egressDo(pReq)
		if err != nil {
			lastFailure = fmt.Sprintf("64KB probe failed: %v", err)
			continue
		}
		if pResp.StatusCode != http.StatusOK && pResp.StatusCode != http.StatusPartialContent {
			_ = pResp.Body.Close()
			lastFailure = fmt.Sprintf("64KB probe HTTP %d", pResp.StatusCode)
			continue
		}
		n, err := io.Copy(io.Discard, io.LimitReader(pResp.Body, probeBytes))
		_ = pResp.Body.Close()
		elapsed := time.Since(start)
		if err != nil || n < probeBytes {
			lastFailure = fmt.Sprintf("64KB probe stalled at %d B in %dms", n, elapsed.Milliseconds())
			continue
		}
		if elapsed > 2*time.Second {
			return Check{Name: "egress " + via, Detail: fmt.Sprintf("%s; 64KB probe slow (%dms > 2000ms)", detail, elapsed.Milliseconds()), Fix: fix}
		}
		return Check{Name: "egress " + via, Pass: true, Detail: fmt.Sprintf("%s, 64KB in %dms", detail, elapsed.Milliseconds())}
	}
	return Check{Name: "egress " + via, Detail: fmt.Sprintf("%s; %s", detail, lastFailure), Fix: fix}
}
