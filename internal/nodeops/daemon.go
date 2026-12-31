package nodeops

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/rawizhere/uncut-core/internal/acme"
	"github.com/rawizhere/uncut-core/internal/config"
	"github.com/rawizhere/uncut-core/internal/db"
	"github.com/rawizhere/uncut-core/internal/setup"
	"github.com/rawizhere/uncut-core/internal/supervisor"
	"github.com/rawizhere/uncut-core/internal/tproxy"
	"github.com/rawizhere/uncut-core/internal/updater"
)

// mtprotoSpec builds the plain mtproto-proxy behind tproxy; only the bridge (or cascaded entry nodes) reaches it.
func mtprotoSpec(settings *config.Settings, logsDir string) supervisor.ProcessSpec {
	args := []string{
		"-u", "nobody",
		"-p", "8888",
		"-H", strconv.Itoa(config.Ports.MTProtoBridge),
		"-S", settings.WebProxySecret,
	}
	for _, extra := range settings.WebProxyExtraSecrets {
		if extra != "" && !strings.EqualFold(extra, settings.WebProxySecret) {
			args = append(args, "-S", extra)
		}
	}
	args = append(args,
		"--aes-pwd", "/etc/mtproxy/proxy-secret",
		"-M", "1",
		"-C", "4096",
	)
	if settings.IP != "" {
		args = append(args, "--nat-info", fmt.Sprintf("127.0.0.1:%s", settings.IP))
	}
	args = append(args, "/etc/mtproxy/proxy-multi.conf")
	return supervisor.ProcessSpec{
		Name:    "mtproto-proxy",
		Command: "mtproto-proxy",
		Args:    args,
		LogPath: filepath.Join(logsDir, "mtproto-proxy.log"),
	}
}

func corednsSpec(opts setup.Options, logsDir string) supervisor.ProcessSpec {
	return supervisor.ProcessSpec{
		Name:    "coredns",
		Command: "coredns",
		Args:    []string{"-conf", setup.CorefilePath(opts.InstallDir)},
		Env:     []string{"GOMEMLIMIT=48MiB"},
		LogPath: filepath.Join(logsDir, "coredns.log"),
	}
}

func tproxySpec(opts setup.Options, logsDir string) supervisor.ProcessSpec {
	return supervisor.ProcessSpec{
		Name:    "tproxy-server",
		Command: "tproxy-server",
		Args:    []string{"-config", filepath.Join(opts.InstallDir, "tproxy/config.json")},
		Env:     []string{"GOMEMLIMIT=128MiB"},
		LogPath: filepath.Join(logsDir, "tproxy-server.log"),
	}
}

// singboxSpec resolves the binary at each call: a Maintenance-installed copy on the volume wins over the image pin.
func singboxSpec(settings *config.Settings, opts setup.Options, logsDir string) supervisor.ProcessSpec {
	spec := supervisor.ProcessSpec{
		Name:    "sing-box",
		Command: updater.SingBoxBin(opts.InstallDir),
		Args:    []string{"run", "-c", filepath.Join(opts.InstallDir, "config.json")},
		Env:     []string{"GOMEMLIMIT=384MiB"},
		LogPath: filepath.Join(logsDir, "sing-box.log"),
	}
	// Probe a purely local loopback TCP listener so liveness checks never trigger outbound Reality fallback handshakes.
	protos := config.ResolveProtocols(settings.Protocols)
	switch {
	case settings.Upstream != "" || settings.Egress != "":
		spec.ProbeAddr = net.JoinHostPort("127.0.0.1", strconv.Itoa(config.Ports.EgressProbe))
	case slices.Contains(protos, string(config.ProtoXHTTPStealth)):
		spec.ProbeAddr = net.JoinHostPort("127.0.0.1", strconv.Itoa(config.Ports.XHTTP))
	case slices.Contains(protos, string(config.ProtoVLESSWS)):
		spec.ProbeAddr = net.JoinHostPort("127.0.0.1", strconv.Itoa(config.Ports.WS))
	case slices.Contains(protos, string(config.ProtoVLESSHTTPUpgrade)):
		spec.ProbeAddr = net.JoinHostPort("127.0.0.1", strconv.Itoa(config.Ports.Upgrade))
	case slices.Contains(protos, string(config.ProtoVLESSGRPC)):
		spec.ProbeAddr = net.JoinHostPort("127.0.0.1", strconv.Itoa(config.Ports.GRPC))
	}
	return spec
}

// desiredSpecs lists every process the settings call for; it is the only place that decides what runs.
func desiredSpecs(s config.Settings, opts setup.Options, logsDir string) []supervisor.ProcessSpec {
	specs := []supervisor.ProcessSpec{
		singboxSpec(&s, opts, logsDir),
		{Name: "nginx", Command: "nginx", Args: []string{"-g", "daemon off;"}},
	}
	if s.LocalMTProtoEnabled() {
		specs = append(specs, mtprotoSpec(&s, logsDir))
	}
	if s.WebProxyEnabled() {
		specs = append(specs, tproxySpec(opts, logsDir))
	}
	if s.DoHEnabled() {
		specs = append(specs, corednsSpec(opts, logsDir))
	}
	return specs
}

// Daemon supervises sing-box, nginx, mtproto-proxy, tproxy-server and coredns, with ACME upkeep, the loopback probe and the control socket.
func Daemon(ctx context.Context, store *db.Store, appCfg *config.AppConfig, opts setup.Options) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	// Both listeners bind before any child starts, so a second daemon fails here instead of fighting over ports.
	health, err := net.Listen("tcp", DaemonAddr)
	if err != nil {
		return fmt.Errorf("bind health listener: %w", err)
	}
	defer func() { _ = health.Close() }()
	control, err := listenControl(controlSocket(opts))
	if err != nil {
		return fmt.Errorf("bind control socket: %w", err)
	}
	defer func() { _ = control.Close() }()

	settings, err := setup.Bootstrap(ctx, store, appCfg, opts)
	if err != nil {
		return fmt.Errorf("bootstrap: %w", err)
	}

	logsDir := filepath.Join(opts.DataDir, "logs")
	if err := os.MkdirAll(logsDir, 0o755); err != nil {
		return fmt.Errorf("create logs directory: %w", err)
	}

	sup := supervisor.New()
	defer sup.StopAll()
	apply := newApplier(ctx, sup, opts, logsDir, settings, func(ctx context.Context, force setup.Changes, activate setup.Activate, restore func() error) error {
		return setup.RebuildAll(ctx, store, opts, force, activate, restore)
	})
	apply.first()
	if ctx.Err() != nil {
		return nil
	}

	var tasks sync.WaitGroup
	tasks.Go(apply.run)

	// Bridge failure modes look identical from outside; this logs which.
	settings = apply.settings
	if settings.WebProxyEnabled() {
		tasks.Go(func() { logBridgeCheck(ctx, settings) })
	}
	tasks.Go(func() {
		acme.MaintainWithRetry(ctx, func() (*acme.Manager, error) {
			snap, err := setup.ReadSnapshot(ctx, store, opts)
			if err != nil {
				return nil, err
			}
			// A renew-cert whose reload failed leaves a new pair on disk that no service has loaded.
			if snap.CertPending() {
				if err := apply.rebuild(ctx, nil, false); err != nil {
					return nil, err
				}
			}
			s := snap.Settings
			return acme.New(s.Domain, s.Email, opts.CertsDir(), opts.WebRoot), nil
		}, func() error {
			// The ssl server and the hysteria2 inbound exist only once a cert does.
			return apply.rebuild(ctx, nil, false)
		})
	})
	tasks.Go(func() {
		tproxy.MaintainTelegramSecrets(ctx, func() bool {
			_, active := sup.GetStatus()["mtproto-proxy"]
			return active
		}, func() {
			if err := apply.rebuild(ctx, []string{"mtproto-proxy"}, false); err != nil {
				slog.Warn("Failed to restart mtproto-proxy after a Telegram config refresh", "error", err)
				return
			}
			slog.Info("Telegram MTProxy configuration refreshed")
		})
	})

	servers := []*http.Server{
		{Handler: healthHandler(sup), ReadTimeout: 5 * time.Second, WriteTimeout: 5 * time.Second},
		{Handler: controlHandler(apply.rebuild), ReadTimeout: 5 * time.Second, WriteTimeout: reloadTimeout},
	}
	served := make(chan error, len(servers))
	for i, l := range []net.Listener{health, control} {
		go func() { served <- servers[i].Serve(l) }()
	}

	slog.Info("Uncut Core daemon started successfully", "timezone", appCfg.Timezone, "domain", settings.Domain)
	var serveErr error
	select {
	case <-ctx.Done():
	case err := <-served:
		serveErr = fmt.Errorf("daemon listener failed: %w", err)
	}
	slog.Info("Shutting down daemon...")
	cancel()
	joinCtx, stopJoin := context.WithTimeout(context.Background(), joinTimeout)
	defer stopJoin()
	for _, server := range servers {
		_ = server.Shutdown(joinCtx)
	}
	joined := make(chan struct{})
	go func() { tasks.Wait(); close(joined) }()
	select {
	case <-joined:
	case <-joinCtx.Done():
		slog.Warn("Background work did not stop in time")
	}
	return serveErr
}

func logBridgeCheck(ctx context.Context, settings config.Settings) {
	if err := tproxy.CheckBridge(ctx, settings.Domain, settings.WebProxySecret); err != nil {
		slog.Warn("Telegram bridge self-check failed", "error", err)
		return
	}
	if err := tproxy.CheckBackend(ctx, settings.WebProxyBackend()); err != nil {
		slog.Warn("Telegram bridge serves its page but the backend is down", "error", err)
		return
	}
	slog.Info("Telegram bridge self-check passed", "domain", settings.Domain)
}

const (
	applyTimeout   = 60 * time.Second
	restoreTimeout = 20 * time.Second
	// reloadTimeout covers one running apply with its rollback plus the queued one.
	reloadTimeout = 2*(applyTimeout+restoreTimeout) + 10*time.Second
	joinTimeout   = 3 * time.Second
	readyTimeout  = 10 * time.Second
	// stableWindow is how long a started process must stay up and answer its probe before an apply succeeds.
	stableWindow = time.Second
)

var errShuttingDown = errors.New("daemon is shutting down, the change is saved and applies on its next start")

type processManager interface {
	Reconcile(ctx context.Context, specs []supervisor.ProcessSpec, restart ...string) ([]string, error)
	Restart(ctx context.Context, name string) error
	SignalProcess(name string, sig os.Signal) error
	GetStatus() map[string]bool
	Generations() map[string]uint64
}

type rebuildRequest struct {
	restart []string
	force   bool
	done    chan error
}

// applier is the single owner of config applies and process changes; requests that wait during an apply share the next one.
type applier struct {
	ctx      context.Context
	sup      processManager
	opts     setup.Options
	logsDir  string
	settings config.Settings
	// retryAll forces every service on the next apply after one left the services in an unknown state.
	retryAll    bool
	requests    chan rebuildRequest
	rebuildAll  func(context.Context, setup.Changes, setup.Activate, func() error) error
	reloadNginx func(context.Context) error
	waitReady   func(context.Context, processManager, []string, string) error
}

func newApplier(ctx context.Context, sup processManager, opts setup.Options, logsDir string, settings config.Settings, rebuildAll func(context.Context, setup.Changes, setup.Activate, func() error) error) *applier {
	return &applier{
		ctx: ctx, sup: sup, opts: opts, logsDir: logsDir, settings: settings,
		requests: make(chan rebuildRequest), rebuildAll: rebuildAll,
		reloadNginx: reloadNginxProc, waitReady: waitStable,
	}
}

// first applies the stored state at start; on failure the services start on the configs already on disk.
func (a *applier) first() {
	ctx, cancel := context.WithTimeout(a.ctx, applyTimeout)
	defer cancel()
	next := a.settings
	err := a.rebuildAll(ctx, setup.Changes{}, func(s config.Settings, _ setup.Changes) error {
		next = s
		return a.reconcile(ctx, s, setup.Changes{}, nil)
	}, nil)
	if err == nil {
		a.settings = next
		return
	}
	if a.ctx.Err() != nil {
		return
	}
	slog.Error("Initial apply failed, starting with configs on disk", "error", err)
	a.retryAll = true
	specs := desiredSpecs(a.settings, a.opts, a.logsDir)
	names := make([]string, len(specs))
	for i, spec := range specs {
		names[i] = spec.Name
	}
	fallbackCtx, stop := context.WithTimeout(a.ctx, applyTimeout)
	defer stop()
	if _, err := a.sup.Reconcile(fallbackCtx, specs, names...); err != nil {
		slog.Error("Some services did not start, retrying in the background", "error", err)
	}
}

func (a *applier) run() {
	for {
		select {
		case <-a.ctx.Done():
			return
		case r := <-a.requests:
			batch := []rebuildRequest{r}
			for more := true; more; {
				select {
				case r := <-a.requests:
					batch = append(batch, r)
				default:
					more = false
				}
			}
			var restart []string
			force := false
			for _, r := range batch {
				force = force || r.force
				restart = append(restart, r.restart...)
			}
			err := a.apply(restart, force)
			for _, r := range batch {
				r.done <- err
			}
		}
	}
}

// rebuild queues an apply and waits for it; when ctx ends first, the daemon still finishes the apply.
func (a *applier) rebuild(ctx context.Context, restart []string, force bool) error {
	r := rebuildRequest{restart: restart, force: force, done: make(chan error, 1)}
	select {
	case a.requests <- r:
	case <-a.ctx.Done():
		return errShuttingDown
	}
	select {
	case err := <-r.done:
		return err
	case <-a.ctx.Done():
		return errShuttingDown
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (a *applier) apply(restart []string, force bool) error {
	ctx, cancel := context.WithTimeout(a.ctx, applyTimeout)
	defer cancel()
	all := force || a.retryAll
	requested := setup.Changes{
		SingBox: all || slices.Contains(restart, "sing-box"),
		Nginx:   all,
		TProxy:  all,
		CoreDNS: all,
	}
	next := a.settings
	uncertain := false
	activate := func(s config.Settings, changes setup.Changes) error {
		next = s
		uncertain = true
		return a.reconcile(ctx, s, changes, restart)
	}
	restore := func() error {
		// The children stop next, so on shutdown only the files roll back.
		if a.ctx.Err() != nil {
			return nil
		}
		rollbackCtx, cancel := context.WithTimeout(a.ctx, restoreTimeout)
		defer cancel()
		err := a.reconcile(rollbackCtx, a.settings, setup.Changes{SingBox: true, Nginx: true, TProxy: true, CoreDNS: true}, nil)
		uncertain = err != nil
		return err
	}
	if err := a.rebuildAll(ctx, requested, activate, restore); err != nil {
		a.retryAll = a.retryAll || uncertain
		return fmt.Errorf("configuration not applied, SQLite changes remain saved: %w", err)
	}
	a.settings = next
	a.retryAll = false
	return nil
}

// reconcile moves the processes to s and waits only for the ones it touched.
func (a *applier) reconcile(ctx context.Context, s config.Settings, changes setup.Changes, restart []string) error {
	restart = slices.Clone(restart)
	if changes.TProxy {
		restart = append(restart, "tproxy-server")
	}
	if changes.CoreDNS {
		restart = append(restart, "coredns")
	}
	specs := desiredSpecs(s, a.opts, a.logsDir)
	moved, err := a.sup.Reconcile(ctx, specs, restart...)
	if err != nil {
		return err
	}
	if changes.SingBox && !slices.Contains(moved, "sing-box") {
		if err := a.sup.SignalProcess("sing-box", syscall.SIGHUP); err != nil {
			slog.Warn("sing-box reload failed, restarting", "error", err)
			if err := a.sup.Restart(ctx, "sing-box"); err != nil {
				return err
			}
		}
		moved = append(moved, "sing-box")
	}
	if changes.Nginx && !slices.Contains(moved, "nginx") {
		if err := a.reloadNginx(ctx); err != nil {
			return fmt.Errorf("reload nginx: %w", err)
		}
		moved = append(moved, "nginx")
	}
	if len(moved) == 0 {
		return nil
	}
	probe := ""
	if slices.Contains(moved, "sing-box") {
		for _, spec := range specs {
			if spec.Name == "sing-box" {
				probe = spec.ProbeAddr
				break
			}
		}
	}
	return a.waitReady(ctx, a.sup, moved, probe)
}

func reloadNginxProc(ctx context.Context) error {
	slog.Info("Reloading nginx configuration")
	return exec.CommandContext(ctx, "nginx", "-s", "reload").Run()
}

// waitStable waits until names keep one generation and the probe answers for a full stableWindow; a crash restarts the window.
func waitStable(ctx context.Context, sup processManager, names []string, probe string) error {
	ctx, cancel := context.WithTimeout(ctx, readyTimeout)
	defer cancel()
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	var since time.Time
	var seen map[string]uint64
	var last error
	for {
		now := sup.Generations()
		last = nil
		moved := since.IsZero()
		for _, name := range names {
			if now[name] == 0 {
				last = fmt.Errorf("%s is down", name)
				break
			}
			moved = moved || now[name] != seen[name]
		}
		if last == nil && probe != "" {
			conn, err := (&net.Dialer{Timeout: time.Second}).DialContext(ctx, "tcp", probe)
			if err == nil {
				_ = conn.Close()
			}
			last = err
		}
		switch {
		case last != nil:
			since = time.Time{}
		case moved:
			since, seen = time.Now(), now
		case time.Since(since) >= stableWindow:
			return nil
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("waiting for services (%v): %w", last, ctx.Err())
		case <-ticker.C:
		}
	}
}

func controlSocket(opts setup.Options) string { return filepath.Join(opts.DataDir, "daemon.sock") }

// listenControl binds the 0600 control socket, replacing one left by a killed daemon.
func listenControl(path string) (net.Listener, error) {
	info, err := os.Lstat(path)
	switch {
	case err == nil && info.Mode().Type() != os.ModeSocket:
		return nil, fmt.Errorf("%s exists and is not a socket", path)
	case err == nil:
		if err := os.Remove(path); err != nil {
			return nil, err
		}
	case !errors.Is(err, os.ErrNotExist):
		return nil, err
	}
	// The umask makes the socket private from its first moment; chmod after Listen would leave a gap.
	old := syscall.Umask(0o177)
	defer syscall.Umask(old)
	return net.Listen("unix", path)
}

// healthHandler is the read-only loopback endpoint for docker, install.sh and doctor.
func healthHandler(sup processManager) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		status := sup.GetStatus()
		code, healthy := http.StatusOK, true
		for _, running := range status {
			if !running {
				code, healthy = http.StatusServiceUnavailable, false
			}
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(code)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"healthy":   healthy,
			"processes": status,
			"time":      time.Now().Format(time.RFC3339),
		})
	})
	return mux
}

// controlHandler serves POST /reload on the control socket for commands that changed the store.
func controlHandler(rebuild func(context.Context, []string, bool) error) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /reload", func(w http.ResponseWriter, r *http.Request) {
		var restart []string
		if v := r.URL.Query().Get("restart"); v != "" {
			restart = strings.Split(v, ",")
		}
		if err := rebuild(r.Context(), restart, r.URL.Query().Get("force") == "1"); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	return mux
}
