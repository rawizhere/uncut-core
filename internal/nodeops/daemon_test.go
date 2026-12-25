package nodeops

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"syscall"
	"testing"

	"github.com/rawizhere/uncut-core/internal/config"
	"github.com/rawizhere/uncut-core/internal/setup"
	"github.com/rawizhere/uncut-core/internal/supervisor"
)

type fakeSupervisor struct {
	procs      map[string]supervisor.ProcessSpec
	running    map[string]bool
	restarted  []string
	signaled   []string
	removed    []string
	signalErr  error
	restartErr error
}

func newFakeSupervisor() *fakeSupervisor {
	return &fakeSupervisor{
		procs:   map[string]supervisor.ProcessSpec{},
		running: map[string]bool{},
	}
}

func (f *fakeSupervisor) AddProcess(spec supervisor.ProcessSpec) {
	f.procs[spec.Name] = spec
	f.running[spec.Name] = true
}

func (f *fakeSupervisor) EnsureProcess(spec supervisor.ProcessSpec) bool {
	prev, exists := f.procs[spec.Name]
	f.procs[spec.Name] = spec
	f.running[spec.Name] = true
	return exists && (prev.Command != spec.Command || !slices.Equal(prev.Args, spec.Args))
}

func (f *fakeSupervisor) RemoveProcess(name string) {
	delete(f.procs, name)
	delete(f.running, name)
	f.removed = append(f.removed, name)
}

func (f *fakeSupervisor) Respec(spec supervisor.ProcessSpec) bool {
	prev, exists := f.procs[spec.Name]
	f.procs[spec.Name] = spec
	return exists && (prev.Command != spec.Command || !slices.Equal(prev.Args, spec.Args) || prev.ProbeAddr != spec.ProbeAddr)
}

func (f *fakeSupervisor) RestartProcess(name string) error {
	f.restarted = append(f.restarted, name)
	return f.restartErr
}

func (f *fakeSupervisor) SignalProcess(name string, sig os.Signal) error {
	f.signaled = append(f.signaled, name+":"+sig.String())
	return f.signalErr
}

func (f *fakeSupervisor) GetStatus() map[string]bool {
	out := make(map[string]bool, len(f.running))
	for k, v := range f.running {
		out[k] = v
	}
	return out
}

func TestDaemonReconcile(t *testing.T) {
	ctx := context.Background()
	opts := setup.DefaultOptions(t.TempDir(), t.TempDir())
	sup := newFakeSupervisor()
	s := config.Settings{
		Domain:         "node.example.com",
		WebProxySecret: "0123456789abcdef0123456789abcdef",
		Protocols:      []string{string(config.ProtoVLESSWS)},
	}
	register(sup, s, opts, opts.LogDir)
	for _, want := range []string{"sing-box", "nginx", "mtproto-proxy", "tproxy-server", "coredns"} {
		if !sup.running[want] {
			t.Fatalf("expected %s registered", want)
		}
	}

	// Disabling WebProxy and DoH removes tproxy-server, mtproto-proxy, and coredns; SIGHUP failure falls back to restart.
	sup.signalErr = errors.New("not running")
	s.WebProxyDisabled = true
	s.DoHDisabled = true
	nginxReloads := 0
	err := reconcileWith(ctx, sup, s, opts, opts.LogDir,
		setup.Changes{SingBox: true, Nginx: true}, nil,
		func() error { nginxReloads++; return nil },
		func(context.Context, processManager, string) error { return nil },
	)
	if err != nil {
		t.Fatalf("reconcileWith: %v", err)
	}
	if nginxReloads != 1 {
		t.Fatalf("expected 1 nginx reload, got %d", nginxReloads)
	}
	if !slices.Contains(sup.signaled, "sing-box:"+syscall.SIGHUP.String()) {
		t.Fatalf("expected SIGHUP attempt, got %v", sup.signaled)
	}
	if !slices.Contains(sup.restarted, "sing-box") {
		t.Fatalf("expected sing-box restart fallback, got %v", sup.restarted)
	}
	for _, gone := range []string{"mtproto-proxy", "tproxy-server", "coredns"} {
		if _, ok := sup.procs[gone]; ok {
			t.Fatalf("expected %s removed", gone)
		}
	}
}

func TestControlHandler(t *testing.T) {
	sup := newFakeSupervisor()
	sup.running["sing-box"] = true
	sup.running["nginx"] = true

	var gotRestart []string
	var gotForce bool
	var rebuildErr error
	h := controlHandler(sup, func(_ context.Context, restart []string, force bool) error {
		gotRestart = restart
		gotForce = force
		return rebuildErr
	})

	// /healthz returns 200 when all up, 503 when any down.
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}
	var payload map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil || payload["healthy"] != true {
		t.Fatalf("unexpected healthz payload: %s", rec.Body.String())
	}

	sup.running["nginx"] = false
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 when nginx down, got %d", rec.Code)
	}

	// POST /reload passes force and restart list.
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/reload?force=1&restart=sing-box,coredns", nil))
	if rec.Code != http.StatusNoContent || !gotForce || !slices.Equal(gotRestart, []string{"sing-box", "coredns"}) {
		t.Fatalf("unexpected reload result: code=%d force=%v restart=%v", rec.Code, gotForce, gotRestart)
	}

	rebuildErr = errors.New("boom")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/reload", nil))
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500 on rebuild error, got %d", rec.Code)
	}
}
