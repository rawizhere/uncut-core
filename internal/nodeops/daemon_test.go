package nodeops

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/rawizhere/uncut-core/internal/config"
	"github.com/rawizhere/uncut-core/internal/setup"
	"github.com/rawizhere/uncut-core/internal/supervisor"
)

type fakeSupervisor struct {
	specs      []supervisor.ProcessSpec
	moved      []string
	restarts   []string
	restarted  []string
	signaled   []string
	running    map[string]bool
	generation func() map[string]uint64
	signalErr  error
	err        error
}

func (f *fakeSupervisor) Reconcile(_ context.Context, specs []supervisor.ProcessSpec, restart ...string) ([]string, error) {
	f.specs, f.restarts = specs, restart
	return f.moved, f.err
}

func (f *fakeSupervisor) Restart(_ context.Context, name string) error {
	f.restarted = append(f.restarted, name)
	return nil
}

func (f *fakeSupervisor) SignalProcess(name string, sig os.Signal) error {
	f.signaled = append(f.signaled, name+":"+sig.String())
	return f.signalErr
}

func (f *fakeSupervisor) GetStatus() map[string]bool     { return f.running }
func (f *fakeSupervisor) Generations() map[string]uint64 { return f.generation() }

func newTestApplier(ctx context.Context, sup processManager, rebuildAll func(context.Context, setup.Changes, setup.Activate, func() error) error) *applier {
	a := newApplier(ctx, sup, setup.Options{InstallDir: "/nonexistent"}, "/logs", config.Settings{}, rebuildAll)
	a.reloadNginx = func(context.Context) error { return nil }
	a.waitReady = func(context.Context, processManager, []string, string) error { return nil }
	return a
}

func TestDesiredSpecs(t *testing.T) {
	names := func(s config.Settings) []string {
		var out []string
		for _, spec := range desiredSpecs(s, setup.Options{}, "/logs") {
			out = append(out, spec.Name)
		}
		return out
	}
	s := config.Settings{Domain: "node.example.com", WebProxySecret: "0123456789abcdef0123456789abcdef"}
	if got := names(s); !slices.Equal(got, []string{"sing-box", "nginx", "mtproto-proxy", "tproxy-server", "coredns"}) {
		t.Fatal(got)
	}
	s.WebProxyDisabled, s.DoHDisabled = true, true
	if got := names(s); !slices.Equal(got, []string{"sing-box", "nginx"}) {
		t.Fatal(got)
	}
}

func TestReconcile(t *testing.T) {
	sup := &fakeSupervisor{}
	a := newTestApplier(t.Context(), sup, nil)
	var waited []string
	waits, reloads := 0, 0
	a.waitReady = func(_ context.Context, _ processManager, names []string, _ string) error {
		waits++
		waited = names
		return nil
	}
	a.reloadNginx = func(context.Context) error { reloads++; return nil }

	if err := a.reconcile(t.Context(), config.Settings{}, setup.Changes{}, nil); err != nil || waits != 0 {
		t.Fatalf("nothing moved, yet waited %d times, err=%v", waits, err)
	}

	sup.signalErr = errors.New("not running")
	if err := a.reconcile(t.Context(), config.Settings{}, setup.Changes{SingBox: true, Nginx: true, CoreDNS: true}, []string{"mtproto-proxy"}); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(sup.signaled, []string{"sing-box:" + syscall.SIGHUP.String()}) || !slices.Equal(sup.restarted, []string{"sing-box"}) {
		t.Fatalf("signaled=%v restarted=%v", sup.signaled, sup.restarted)
	}
	if reloads != 1 || !slices.Equal(waited, []string{"sing-box", "nginx"}) || !slices.Equal(sup.restarts, []string{"mtproto-proxy", "coredns"}) {
		t.Fatalf("reloads=%d waited=%v restarts=%v", reloads, waited, sup.restarts)
	}

	// A process the supervisor already restarted must not get a reload on top.
	sup.moved, sup.signaled = []string{"sing-box", "nginx"}, nil
	if err := a.reconcile(t.Context(), config.Settings{}, setup.Changes{SingBox: true, Nginx: true}, nil); err != nil || reloads != 1 || len(sup.signaled) != 0 {
		t.Fatalf("reloads=%d signaled=%v err=%v", reloads, sup.signaled, err)
	}
}

func TestRetryAll(t *testing.T) {
	failure := errors.New("failed")
	var requested setup.Changes
	stage := ""
	sup := &fakeSupervisor{}
	a := newTestApplier(t.Context(), sup, func(_ context.Context, c setup.Changes, activate setup.Activate, restore func() error) error {
		requested = c
		if stage == "render" {
			return failure
		}
		if err := activate(config.Settings{}, c); err != nil {
			return errors.Join(err, restore())
		}
		return nil
	})
	stage = "render"
	if err := a.apply(nil, false); !errors.Is(err, failure) || a.retryAll {
		t.Fatalf("render failure: retryAll=%t err=%v", a.retryAll, err)
	}
	stage = "activate"
	calls := 0
	a.waitReady = func(context.Context, processManager, []string, string) error {
		if calls++; calls == 1 {
			return failure
		}
		return nil
	}
	if err := a.apply([]string{"sing-box"}, false); err == nil || a.retryAll {
		t.Fatalf("good rollback: retryAll=%t err=%v", a.retryAll, err)
	}
	sup.err = failure
	if err := a.apply(nil, false); err == nil || !a.retryAll {
		t.Fatalf("failed rollback: retryAll=%t err=%v", a.retryAll, err)
	}
	sup.err = nil
	if err := a.apply(nil, false); err != nil || a.retryAll || requested != (setup.Changes{SingBox: true, Nginx: true, TProxy: true, CoreDNS: true}) {
		t.Fatalf("recovery: retryAll=%t requested=%+v err=%v", a.retryAll, requested, err)
	}
}

func TestRebuildQueue(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, stop := context.WithCancel(t.Context())
		release := make(chan struct{})
		sup := &fakeSupervisor{}
		applies := 0
		var applyErr error
		a := newTestApplier(ctx, sup, func(ctx context.Context, c setup.Changes, activate setup.Activate, _ func() error) error {
			applies++
			<-release
			applyErr = errors.Join(applyErr, ctx.Err())
			return activate(config.Settings{}, c)
		})
		go a.run()

		// The first caller gives up while its apply runs; three more wait for the next one.
		caller, cancel := context.WithCancel(ctx)
		first := make(chan error, 1)
		go func() { first <- a.rebuild(caller, nil, false) }()
		synctest.Wait()
		queued := make(chan error, 3)
		for _, name := range []string{"coredns", "sing-box", "mtproto-proxy"} {
			go func() { queued <- a.rebuild(ctx, []string{name}, false) }()
		}
		synctest.Wait()
		cancel()
		if err := <-first; !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
		close(release)
		for range 3 {
			if err := <-queued; err != nil {
				t.Fatal(err)
			}
		}
		slices.Sort(sup.restarts)
		if applies != 2 || applyErr != nil || !slices.Equal(sup.restarts, []string{"coredns", "mtproto-proxy", "sing-box"}) {
			t.Fatalf("applies=%d applyErr=%v restarts=%v", applies, applyErr, sup.restarts)
		}
		stop()
		synctest.Wait()
		if err := a.rebuild(context.Background(), nil, false); !errors.Is(err, errShuttingDown) {
			t.Fatal(err)
		}
	})
}

func TestWaitStable(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		start := time.Now()
		// nginx crashes after 500ms and comes back as generation 2 at 900ms.
		sup := &fakeSupervisor{generation: func() map[string]uint64 {
			switch up := time.Since(start); {
			case up < 500*time.Millisecond:
				return map[string]uint64{"nginx": 1}
			case up < 900*time.Millisecond:
				return map[string]uint64{"nginx": 0}
			}
			return map[string]uint64{"nginx": 2}
		}}
		if err := waitStable(t.Context(), sup, []string{"nginx"}, ""); err != nil {
			t.Fatal(err)
		}
		if took := time.Since(start); took < 1900*time.Millisecond {
			t.Fatalf("accepted a crashed process after %s", took)
		}
		sup.generation = func() map[string]uint64 { return map[string]uint64{} }
		if err := waitStable(t.Context(), sup, []string{"nginx"}, ""); err == nil || !strings.Contains(err.Error(), "nginx is down") {
			t.Fatal(err)
		}
	})
}

func TestHealthHandler(t *testing.T) {
	sup := &fakeSupervisor{running: map[string]bool{"sing-box": true, "nginx": true}}
	h := healthHandler(sup)
	get := func(method, path string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(method, path, nil))
		return rec
	}
	rec := get(http.MethodGet, "/healthz")
	var payload map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil || rec.Code != http.StatusOK || payload["healthy"] != true {
		t.Fatalf("code=%d body=%s", rec.Code, rec.Body)
	}
	sup.running["nginx"] = false
	if rec := get(http.MethodGet, "/healthz"); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 when nginx is down, got %d", rec.Code)
	}
	if rec := get(http.MethodPost, "/reload"); rec.Code != http.StatusNotFound {
		t.Fatalf("the TCP listener must not reload, got %d", rec.Code)
	}
}

func TestControlSocket(t *testing.T) {
	// t.TempDir is too long for a macOS socket path.
	dir, err := os.MkdirTemp("/tmp", "uncut")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	path := filepath.Join(dir, "daemon.sock")
	rel := socketReloader{path: path}
	if err := rel.Reload(t.Context()); err == nil || !strings.Contains(err.Error(), "daemon") {
		t.Fatalf("expected an unreachable daemon error, got %v", err)
	}

	// A killed daemon leaves its socket file behind.
	stale, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	stale.SetUnlinkOnClose(false)
	_ = stale.Close()
	l, err := listenControl(path)
	if err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("mode=%v err=%v", info.Mode(), err)
	}

	var restart []string
	var force bool
	var rebuildErr error
	server := &http.Server{Handler: controlHandler(func(_ context.Context, r []string, f bool) error {
		restart, force = r, f
		return rebuildErr
	})}
	go func() { _ = server.Serve(l) }()
	defer func() { _ = server.Close() }()
	if err := rel.Reload(t.Context(), "sing-box", "coredns"); err != nil || force || !slices.Equal(restart, []string{"sing-box", "coredns"}) {
		t.Fatalf("restart=%v force=%t err=%v", restart, force, err)
	}
	if err := rel.ForceReload(t.Context()); err != nil || !force {
		t.Fatalf("force=%t err=%v", force, err)
	}
	rebuildErr = errors.New("boom")
	if err := rel.Reload(t.Context()); err == nil || !strings.Contains(err.Error(), "boom") {
		t.Fatal(err)
	}

	regular := filepath.Join(dir, "file")
	if err := os.WriteFile(regular, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := listenControl(regular); err == nil {
		t.Fatal("replaced a regular file")
	}
}

func TestDaemonBindError(t *testing.T) {
	l, err := net.Listen("tcp", DaemonAddr)
	if err != nil {
		t.Skip("health port is in use")
	}
	defer func() { _ = l.Close() }()
	if err := Daemon(t.Context(), nil, nil, setup.Options{DataDir: t.TempDir()}); err == nil || !strings.Contains(err.Error(), "bind health listener") {
		t.Fatal(err)
	}
}
