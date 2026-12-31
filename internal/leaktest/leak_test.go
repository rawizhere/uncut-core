// Package leaktest checks that a real sing-box behind a real nginx frees every session its clients abandon.
package leaktest

import (
	"bytes"
	"cmp"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/rawizhere/uncut-core/internal/config"
	"github.com/rawizhere/uncut-core/internal/links"
	"github.com/rawizhere/uncut-core/internal/nginx"
	"github.com/rawizhere/uncut-core/internal/setup"
	"github.com/rawizhere/uncut-core/internal/singbox"
	"github.com/rawizhere/uncut-core/internal/transport"
)

const (
	domain           = "node.test"
	realitySNI       = "reality.test"
	realityPort      = 9443
	socksPort        = 30000
	bystanderSockets = 6
	goroutineJitter  = 8
)

const sessionTimeout = "6s"

type flowKind string

const (
	flowTCP flowKind = "tcp"
	flowUDP flowKind = "udp"
	flowMux flowKind = "mux"
)

type node struct {
	bin, dir, ip string
	settings     config.Settings
	clients      []config.Client
	tcp, udp     string
	nginx        *proc
}

var protocols = []struct {
	proto config.InboundProtocol
	kinds []flowKind
	link  func(config.Client, config.Settings) string
}{
	{config.ProtoXHTTPStealth, []flowKind{flowTCP, flowUDP, flowMux}, links.GenerateXHTTPStealthLink},
	{config.ProtoVLESSWS, []flowKind{flowTCP, flowUDP, flowMux}, links.GenerateVLESSWSLink},
	{config.ProtoVLESSHTTPUpgrade, []flowKind{flowTCP, flowUDP, flowMux}, links.GenerateVLESSHTTPUpgradeLink},
	{config.ProtoVLESSGRPC, []flowKind{flowTCP, flowUDP, flowMux}, links.GenerateVLESSGRPCLink},
	{config.ProtoVLESSReality, []flowKind{flowTCP, flowMux}, links.GenerateVLESSRealityLink},
	{config.ProtoHysteria2, []flowKind{flowTCP, flowUDP}, links.GenerateHysteria2Link},
}

func TestScriptRunsEveryProtocol(t *testing.T) {
	script, err := os.ReadFile("../../deployments/leaktest.sh")
	must(t, err)
	want := []string{string(config.ProtoAmneziaWG)}
	for _, p := range protocols {
		want = append(want, string(p.proto))
		if !regexp.MustCompile(`for proto in .*\b` + string(p.proto) + `\b`).Match(script) {
			t.Errorf("leaktest.sh does not run %s", p.proto)
		}
	}
	for _, name := range config.DefaultProtocolNames() {
		if !slices.Contains(want, name) {
			t.Errorf("no leak test for %s", name)
		}
	}
}

func serverBinary(t *testing.T) string {
	bin := os.Getenv("LEAKTEST_SINGBOX")
	if bin == "" {
		t.Skip("set LEAKTEST_SINGBOX to run inside the node image")
	}
	if runtime.GOOS != "linux" || os.Geteuid() != 0 {
		t.Fatal("needs root in a disposable Linux container")
	}
	return bin
}

func TestReload(t *testing.T) {
	n := newNode(t, serverBinary(t))
	idle := n.idleGoroutines(t)
	srv := n.startServer(t)
	empty := srv.sockets(t)
	for range 20 {
		srv.signal(t, syscall.SIGHUP)
		time.Sleep(1500 * time.Millisecond)
	}
	if left := srv.settle(t, empty, 10*time.Second); left > empty {
		t.Errorf("%d sockets left after reloads, want %d", left, empty)
	}
	checkGoroutines(t, "reload", srv.dump(t), idle)
}

func TestAbandonedSessions(t *testing.T) {
	bin := serverBinary(t)
	sessions, err := strconv.Atoi(cmp.Or(os.Getenv("LEAKTEST_SESSIONS"), "50"))
	if err != nil {
		t.Fatal(err)
	}
	n := newNode(t, bin)
	idle := n.idleGoroutines(t)
	for _, p := range protocols {
		for _, kind := range p.kinds {
			t.Run(string(p.proto)+"/"+string(kind), func(t *testing.T) {
				n.check(t, p.proto, kind, p.link(n.clients[0], n.settings), sessions, idle)
			})
		}
	}
}

func (n *node) check(t *testing.T, proto config.InboundProtocol, kind flowKind, link string, sessions, idle int) {
	srv := n.startServer(t)
	empty := srv.sockets(t)
	settle := 45 * time.Second

	byLink := strings.Replace(link, n.clients[0].UUID, n.clients[1].UUID, 1)
	bystander := n.startClient(t, kind, byLink, socksPort+1, 443)
	live := bystander.open(t)
	stop, done := make(chan struct{}), make(chan error, 1)
	go func() {
		for {
			select {
			case <-stop:
				done <- nil
				return
			case <-time.After(time.Second):
				if err := live.ping(); err != nil {
					done <- err
					return
				}
			}
		}
	}()

	modes := []string{"kill", "stall"}
	if proto != config.ProtoHysteria2 {
		modes = append(modes, "reset")
	}
	for _, mode := range modes {
		n.writeNginx(t, mode == "stall")
		n.nginx.signal(t, syscall.SIGHUP)
		time.Sleep(time.Second)
		base := srv.sockets(t)
		peak := 0
		for left := sessions; left > 0; left -= 250 {
			port, abort := 443, func() {}
			if mode == "reset" {
				port, abort = resetProxy(t)
			}
			c := n.startClient(t, kind, link, socksPort, port)
			open := c.openMany(t, min(left, 250))
			time.Sleep(3 * time.Second)
			for _, s := range open {
				if err := s.ping(); err != nil {
					t.Fatalf("%s: idle session was dropped: %v", mode, err)
				}
			}
			peak = max(peak, srv.sockets(t))
			abort()
			if mode == "stall" {
				c.signal(t, syscall.SIGSTOP)
				time.Sleep(10 * time.Second)
			}
			c.kill()
			for _, s := range open {
				s.close()
			}
		}
		left := srv.settle(t, base+bystanderSockets, settle)
		t.Logf("%s: %d sessions, sockets base=%d peak=%d left=%d", mode, sessions, base, peak, left)
		if left > base+bystanderSockets {
			t.Errorf("%s: %d of %d sessions leaked a socket", mode, left-base, sessions)
		}
	}
	close(stop)
	if err := <-done; err != nil {
		t.Errorf("bystander session was dropped: %v", err)
	}
	live.close()
	time.Sleep(time.Second)
	bystander.kill()

	if left := srv.settle(t, empty, settle); left > empty {
		t.Errorf("%d sockets left without clients, want %d", left, empty)
	}
	checkGoroutines(t, "abandon", srv.dump(t), idle)
	n.checkDisable(t, kind, link, byLink, idle)
}

func checkGoroutines(t *testing.T, stage, dump string, idle int) {
	got := strings.Count(dump, "\ngoroutine ")
	t.Logf("%s: goroutines idle=%d left=%d", stage, idle, got)
	if got > idle+goroutineJitter {
		t.Errorf("%s: %d goroutines left, idle server has %d\n%s", stage, got, idle, blocked(dump))
	}
}

func (n *node) checkDisable(t *testing.T, kind flowKind, link, enabledLink string, idle int) {
	srv := n.startServer(t)
	empty := srv.sockets(t)
	c := n.startClient(t, kind, link, socksPort, 443)
	open := c.openMany(t, 20)
	enabled := n.startClient(t, kind, enabledLink, socksPort+1, 443)
	held := enabled.openMany(t, 20)
	users := slices.Clone(n.clients)
	users[0].Disabled = true
	n.writeServer(t, users)
	defer n.writeServer(t, n.clients)
	srv.signal(t, syscall.SIGHUP)
	time.Sleep(3 * time.Second)
	for i, s := range open {
		if s.ping() == nil {
			t.Errorf("disabled client still has session %d", i)
		}
		s.close()
	}
	if s, err := c.dial(); err == nil {
		s.close()
		t.Error("disabled client opened a new session")
	}
	survived := 0
	for _, s := range held {
		if s.ping() == nil {
			survived++
		}
		s.close()
	}
	enabled.open(t).close()
	enabled.kill()
	c.kill()
	// A rejected Hysteria2 client is shown the masquerade site, whose idle connection nginx keeps for 75 seconds.
	left := srv.settle(t, empty, 100*time.Second)
	t.Logf("disable: sockets empty=%d left=%d, %d of %d enabled sessions survived the reload", empty, left, survived, len(held))
	if left > empty {
		t.Errorf("disable: %d sockets left, want %d", left, empty)
	}
	// sing-box holds an XHTTP session without a download stream for 30 seconds.
	time.Sleep(31 * time.Second)
	checkGoroutines(t, "disable", srv.dump(t), idle)
}

func newNode(t *testing.T, bin string) *node {
	n := &node{bin: bin, dir: t.TempDir()}
	addrs, err := net.InterfaceAddrs()
	must(t, err)
	for _, a := range addrs {
		if ip := a.(*net.IPNet).IP; ip.To4() != nil && !ip.IsLoopback() {
			n.ip = ip.String()
		}
	}
	if n.ip == "" {
		t.Fatal("no address besides loopback")
	}
	key := func() (string, string) {
		priv, pub, err := setup.RandomWGKeyPair()
		must(t, err)
		return priv, pub
	}
	realityPriv, realityPub, err := setup.X25519KeyPair()
	must(t, err)
	obfs := setup.RandomAWGObfs()
	n.settings = config.Settings{
		Domain: domain, Protocols: config.DefaultProtocolNames(), Transport: transport.Generate(),
		RealityPrivKey: base64.RawURLEncoding.EncodeToString(realityPriv), RealityPubKey: base64.RawURLEncoding.EncodeToString(realityPub),
		RealityShortID: "0123456789abcdef", RealityServerName: realitySNI, Fingerprint: config.DefaultFingerprint,
		AmneziaWGHeaderKey: setup.RandomAWGSecret(), AmneziaWGObfs: &obfs,
		DoHDisabled: true, WebProxyDisabled: true, LogLevel: "error",
	}
	n.settings.AmneziaWGPrivKey, n.settings.AmneziaWGPubKey = key()
	for i := range 2 {
		c := config.Client{Name: fmt.Sprintf("client%d", i), UUID: fmt.Sprintf("11111111-1111-4111-8111-11111111111%d", i)}
		c.AWG = &config.ClientAWG{PSK: setup.RandomAWGSecret(), IP: fmt.Sprintf("10.8.0.%d/32", i+2)}
		c.AWG.PrivKey, c.AWG.PubKey = key()
		n.clients = append(n.clients, c)
	}
	n.writeCert(t)
	n.startTargets(t)
	n.startNginx(t)
	n.writeServer(t, n.clients)
	return n
}

func (n *node) writeCert(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	must(t, err)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{domain, realitySNI}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	must(t, err)
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	must(t, err)
	crtPath, keyPath := config.CertPaths(n.dir, domain)
	write(t, crtPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	write(t, keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}))
}

func (n *node) startTargets(t *testing.T) {
	tcp, err := net.Listen("tcp", n.ip+":0")
	must(t, err)
	udp, err := net.ListenPacket("udp", n.ip+":0")
	must(t, err)
	crt, key := config.CertPaths(n.dir, domain)
	pair, err := tls.LoadX509KeyPair(crt, key)
	must(t, err)
	site, err := tls.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", realityPort), &tls.Config{Certificates: []tls.Certificate{pair}, NextProtos: []string{"h2", "http/1.1"}})
	must(t, err)
	t.Cleanup(func() { _ = errors.Join(tcp.Close(), udp.Close(), site.Close()) })
	n.tcp, n.udp = tcp.Addr().String(), udp.LocalAddr().String()
	for _, l := range []net.Listener{tcp, site} {
		go func() {
			for {
				c, err := l.Accept()
				if err != nil {
					return
				}
				go func() {
					_, _ = io.Copy(c, c)
					_ = c.Close()
				}()
			}
		}()
	}
	go func() {
		buf := make([]byte, 2048)
		for {
			k, from, err := udp.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = udp.WriteTo(buf[:k], from)
		}
	}()
}

var (
	nginxTimeout   = regexp.MustCompile(`((?:proxy|grpc)_(?:read|send)_timeout) \S+;`)
	nginxKeepalive = regexp.MustCompile(`(?m)^(    keepalive_timeout) (?:360|120)s;`)
	streamPass     = regexp.MustCompile(`(?m)^(        proxy_pass .*;)$`)
)

func (n *node) startNginx(t *testing.T) {
	n.writeNginx(t, false)
	n.nginx = start(t, filepath.Join(n.dir, "nginx.out"), "nginx", "-g", "daemon off;")
	waitPort(t, config.Ports.HTTPSFallback)
}

func (n *node) writeNginx(t *testing.T, short bool) {
	files, err := nginx.Files(nginx.RenderOptions{Settings: n.settings, InstallDir: n.dir, SubsDir: n.dir, LogDir: n.dir, WebRoot: n.dir, HasCert: true})
	must(t, err)
	for path, body := range files {
		body = nginxKeepalive.ReplaceAll(body, []byte("$1 2s;"))
		if !short {
			write(t, path, body)
			continue
		}
		if strings.HasSuffix(path, nginx.StreamFileName) {
			body = streamPass.ReplaceAll(body, []byte("$1\n        proxy_timeout "+sessionTimeout+";"))
		} else {
			body = nginxTimeout.ReplaceAll(body, []byte("$1 "+sessionTimeout+";"))
		}
		write(t, path, body)
	}
}

func (n *node) serverConfig() string { return filepath.Join(n.dir, "server.json") }

func (n *node) writeServer(t *testing.T, clients []config.Client) {
	raw, err := singbox.GenerateConfig(n.settings, clients, singbox.RenderOptions{InstallDir: n.dir, HasCert: true})
	must(t, err)
	var cfg map[string]any
	must(t, json.Unmarshal(raw, &cfg))
	route := cfg["route"].(map[string]any)
	route["rules"] = slices.DeleteFunc(route["rules"].([]any), func(r any) bool { return r.(map[string]any)["ip_is_private"] == true })
	for _, in := range cfg["inbounds"].([]any) {
		if in := in.(map[string]any); in["tag"] == "vless-reality" {
			in["tls"].(map[string]any)["reality"].(map[string]any)["handshake"] = map[string]any{"server": "127.0.0.1", "server_port": realityPort}
		}
	}
	writeJSON(t, n.serverConfig(), cfg)
}

func (n *node) startServer(t *testing.T) *proc {
	p := start(t, filepath.Join(n.dir, "server.out"), n.bin, "run", "-c", n.serverConfig())
	waitPort(t, config.Ports.XHTTP)
	time.Sleep(time.Second)
	return p
}

func (n *node) idleGoroutines(t *testing.T) int {
	return strings.Count(n.startServer(t).dump(t), "\ngoroutine ")
}

func (n *node) startClient(t *testing.T, kind flowKind, link string, socks, port int) *client {
	cfg := map[string]any{
		"log":      map[string]any{"level": "error"},
		"inbounds": []any{map[string]any{"type": "socks", "listen": "127.0.0.1", "listen_port": socks}},
	}
	out, err := singbox.UpstreamOutbound(link)
	must(t, err)
	out["server"], out["server_port"] = "127.0.0.1", port
	if _, reality := out["tls"].(map[string]any)["reality"]; !reality {
		out["tls"].(map[string]any)["insecure"] = true
	}
	// sing-box sends UDP as an XUDP mux session unless told otherwise.
	if kind == flowUDP && out["type"] == "vless" {
		out["packet_encoding"] = ""
	}
	cfg["outbounds"] = []any{out}
	path := filepath.Join(n.dir, fmt.Sprintf("client%d.json", socks))
	writeJSON(t, path, cfg)
	p := start(t, path+".out", n.bin, "run", "-c", path)
	waitPort(t, socks)
	return &client{proc: p, node: n, kind: kind, socks: fmt.Sprintf("127.0.0.1:%d", socks)}
}

type proc struct {
	cmd  *exec.Cmd
	out  string
	done chan struct{}
}

func start(t *testing.T, out, name string, args ...string) *proc {
	t.Helper()
	f, err := os.Create(out)
	must(t, err)
	cmd := exec.Command(name, args...)
	cmd.Stdout, cmd.Stderr = f, f
	must(t, cmd.Start())
	p := &proc{cmd: cmd, out: out, done: make(chan struct{})}
	go func() {
		_ = cmd.Wait()
		_ = f.Close()
		close(p.done)
	}()
	t.Cleanup(func() {
		p.kill()
		if t.Failed() {
			log, _ := os.ReadFile(out)
			log, _, _ = bytes.Cut(log, []byte("SIGQUIT"))
			t.Logf("%s: %s", filepath.Base(out), log[:min(len(log), 1500)])
		}
	})
	return p
}

func (p *proc) signal(t *testing.T, s os.Signal) { must(t, p.cmd.Process.Signal(s)) }

func (p *proc) kill() {
	_ = p.cmd.Process.Kill()
	<-p.done
}

// sockets counts descriptors because /proc/net/tcp omits sockets in the CLOSE state.
func (p *proc) sockets(t *testing.T) int {
	t.Helper()
	dir := fmt.Sprintf("/proc/%d/fd", p.cmd.Process.Pid)
	fds, err := os.ReadDir(dir)
	must(t, err)
	count := 0
	for _, fd := range fds {
		if to, err := os.Readlink(filepath.Join(dir, fd.Name())); err == nil && strings.HasPrefix(to, "socket:") {
			count++
		}
	}
	return count
}

func (p *proc) settle(t *testing.T, want int, limit time.Duration) int {
	t.Helper()
	left := p.sockets(t)
	for deadline := time.Now().Add(limit); left > want && time.Now().Before(deadline); left = p.sockets(t) {
		time.Sleep(500 * time.Millisecond)
	}
	return left
}

func (p *proc) dump(t *testing.T) string {
	t.Helper()
	p.signal(t, syscall.SIGQUIT)
	<-p.done
	out, err := os.ReadFile(p.out)
	must(t, err)
	return string(out)
}

func blocked(dump string) string {
	args := regexp.MustCompile(`\([^()]*\)$`)
	seen := map[string]int{}
	for _, g := range strings.Split(dump, "\n\n") {
		var frames []string
		for _, line := range strings.Split(g, "\n") {
			if strings.HasPrefix(line, "github.com/") && len(frames) < 5 {
				frames = append(frames, args.ReplaceAllString(line, ""))
			}
		}
		if len(frames) > 0 {
			seen[strings.Join(frames, "\n    ")]++
		}
	}
	var out []string
	for stack, count := range seen {
		out = append(out, fmt.Sprintf("%6d  %s", count, stack))
	}
	slices.Sort(out)
	slices.Reverse(out)
	return strings.Join(out[:min(len(out), 5)], "\n")
}

type client struct {
	*proc
	node  *node
	kind  flowKind
	socks string
}

type session struct {
	conn, udpControl net.Conn
	udpHeader        []byte
}

func (s *session) close() {
	_ = s.conn.Close()
	if s.udpControl != nil {
		_ = s.udpControl.Close()
	}
}

func (s *session) ping() error {
	msg := append(slices.Clone(s.udpHeader), "ping"...)
	if err := s.conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		return err
	}
	if _, err := s.conn.Write(msg); err != nil {
		return err
	}
	buf := make([]byte, 64)
	if s.udpControl == nil {
		_, err := io.ReadFull(s.conn, buf[:4])
		return err
	}
	k, err := s.conn.Read(buf)
	if err == nil && !bytes.HasSuffix(buf[:k], []byte("ping")) {
		return fmt.Errorf("unexpected echo %x", buf[:k])
	}
	return err
}

func (c *client) dial() (*session, error) {
	target, cmd := c.node.tcp, byte(1)
	if c.kind != flowTCP {
		target, cmd = c.node.udp, 3
	}
	to, err := net.ResolveTCPAddr("tcp", target)
	if err != nil {
		return nil, err
	}
	addr := append([]byte{1}, to.IP.To4()...)
	addr = append(addr, byte(to.Port>>8), byte(to.Port))
	conn, err := net.DialTimeout("tcp", c.socks, 5*time.Second)
	if err != nil {
		return nil, err
	}
	s := &session{conn: conn}
	reply := make([]byte, 12)
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	request := addr
	if cmd == 3 {
		// A UDP request names the client's own address, zeros mean it is not known yet.
		request = []byte{1, 0, 0, 0, 0, 0, 0}
	}
	_, err = conn.Write(append([]byte{5, 1, 0}, append([]byte{5, cmd, 0}, request...)...))
	if err == nil {
		_, err = io.ReadFull(conn, reply)
	}
	if err == nil && reply[3] != 0 {
		err = fmt.Errorf("socks error %d", reply[3])
	}
	if err == nil && cmd == 3 {
		relay := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(reply[10])<<8 | int(reply[11])}
		s.udpControl, s.udpHeader = conn, append([]byte{0, 0, 0}, addr...)
		var udp *net.UDPConn
		if udp, err = net.DialUDP("udp", nil, relay); err == nil {
			s.conn = udp
		}
	}
	if err == nil {
		err = s.ping()
	}
	if err != nil {
		s.close()
		return nil, err
	}
	return s, nil
}

func (c *client) open(t *testing.T) *session {
	t.Helper()
	var s *session
	var err error
	for range 5 {
		if s, err = c.dial(); err == nil {
			return s
		}
		time.Sleep(500 * time.Millisecond)
	}
	t.Fatalf("open %s session: %v", c.kind, err)
	return nil
}

func (c *client) openMany(t *testing.T, count int) []*session {
	t.Helper()
	out := []*session{c.open(t)}
	var mu sync.Mutex
	var wg sync.WaitGroup
	var failed error
	gate := make(chan struct{}, 16)
	for range count - 1 {
		wg.Go(func() {
			gate <- struct{}{}
			defer func() { <-gate }()
			s, err := c.dial()
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				failed = err
				return
			}
			out = append(out, s)
		})
	}
	wg.Wait()
	if failed != nil {
		t.Fatalf("open %s sessions, %d of %d ready: %v", c.kind, len(out), count, failed)
	}
	return out
}

func resetProxy(t *testing.T) (int, func()) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	must(t, err)
	var mu sync.Mutex
	var conns []*net.TCPConn
	go func() {
		for {
			in, err := l.Accept()
			if err != nil {
				return
			}
			out, err := net.Dial("tcp", "127.0.0.1:443")
			if err != nil {
				_ = in.Close()
				continue
			}
			mu.Lock()
			conns = append(conns, out.(*net.TCPConn), in.(*net.TCPConn))
			mu.Unlock()
			go func() { _, _ = io.Copy(out, in) }()
			go func() { _, _ = io.Copy(in, out) }()
		}
	}()
	return l.Addr().(*net.TCPAddr).Port, func() {
		_ = l.Close()
		mu.Lock()
		defer mu.Unlock()
		for _, c := range conns {
			_ = c.SetLinger(0)
			_ = c.Close()
		}
	}
}

func waitPort(t *testing.T, port int) {
	t.Helper()
	for range 100 {
		if c, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", port)); err == nil {
			_ = c.Close()
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("port %d did not open", port)
}

func write(t *testing.T, path string, data []byte) {
	t.Helper()
	must(t, os.MkdirAll(filepath.Dir(path), 0o755))
	must(t, os.WriteFile(path, data, 0o600))
}

func writeJSON(t *testing.T, path string, v any) {
	t.Helper()
	data, err := json.Marshal(v)
	must(t, err)
	write(t, path, data)
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
