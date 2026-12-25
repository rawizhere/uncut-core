package nodeops

import (
	"context"
	"encoding/json"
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

// Daemon supervises sing-box, nginx, mtproto-proxy, tproxy-server and coredns, with ACME upkeep and the loopback probe and control endpoint.
func Daemon(ctx context.Context, store *db.Store, appCfg *config.AppConfig, opts setup.Options) error {
	settings, err := setup.Bootstrap(ctx, store, appCfg, opts)
	if err != nil {
		return fmt.Errorf("bootstrap: %w", err)
	}

	logsDir := filepath.Join(opts.DataDir, "logs")
	_ = os.MkdirAll(logsDir, 0o755)

	sup := supervisor.New()
	var next config.Settings
	start := func(s config.Settings, _ setup.Changes) error {
		next = s
		register(sup, s, opts, logsDir)
		sup.StartAll()
		return ready(ctx, sup, singboxSpec(&s, opts, logsDir).ProbeAddr)
	}
	initialErr := setup.RebuildAll(ctx, store, opts, setup.Changes{}, start, nil)
	if initialErr == nil {
		settings = next
	} else {
		slog.Error("Initial apply failed, starting with configs on disk", "error", initialErr)
		sup.StopAll()
		sup = supervisor.New()
		register(sup, settings, opts, logsDir)
		sup.StartAll()
	}
	defer sup.StopAll()

	var mu sync.Mutex
	retryAll := initialErr != nil
	rebuild := func(ctx context.Context, restart []string, force bool) error {
		mu.Lock()
		defer mu.Unlock()
		requested := setup.Changes{
			SingBox: force || retryAll || slices.Contains(restart, "sing-box"),
			Nginx:   force || retryAll,
			TProxy:  force || retryAll || slices.Contains(restart, "tproxy-server"),
			CoreDNS: force || retryAll || slices.Contains(restart, "coredns"),
		}
		var next config.Settings
		activate := func(s config.Settings, changes setup.Changes) error {
			next = s
			return reconcile(ctx, sup, s, opts, logsDir, changes, restart)
		}
		restore := func() error {
			rollbackCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			return reconcile(rollbackCtx, sup, settings, opts, logsDir, setup.Changes{SingBox: true, Nginx: true, TProxy: true, CoreDNS: true}, nil)
		}
		if err := setup.RebuildAll(ctx, store, opts, requested, activate, restore); err != nil {
			retryAll = true
			return fmt.Errorf("configuration not applied, SQLite changes remain saved: %w", err)
		}
		settings = next
		retryAll = false
		return nil
	}

	// Bridge failure modes look identical from outside; this logs which.
	if settings.WebProxyEnabled() {
		settings := settings
		go func() {
			if err := tproxy.CheckBridge(ctx, settings.Domain, settings.WebProxySecret); err != nil {
				slog.Warn("Telegram bridge self-check failed", "error", err)
				return
			}
			if err := tproxy.CheckBackend(ctx, settings.WebProxyBackend()); err != nil {
				slog.Warn("Telegram bridge serves its page but the backend is down", "error", err)
				return
			}
			slog.Info("Telegram bridge self-check passed", "domain", settings.Domain)
		}()
	}

	initialDomain := settings.Domain

	go acme.Maintain(ctx, func() (*acme.Manager, error) {
		s, err := setup.Load(store, opts)
		if err != nil {
			return nil, err
		}
		return acme.New(s.Domain, s.Email, opts.CertsDir(), opts.WebRoot), nil
	}, func() {
		// The ssl server and the hysteria2 inbound exist only once a cert does.
		if err := rebuild(ctx, nil, false); err != nil {
			slog.Warn("Failed to rebuild configs after certificate issuance", "error", err)
		}
	})

	go tproxy.MaintainTelegramSecrets(ctx, func() bool {
		_, active := sup.GetStatus()["mtproto-proxy"]
		return active
	}, func() {
		if _, active := sup.GetStatus()["mtproto-proxy"]; !active {
			return
		}
		if err := sup.RestartProcess("mtproto-proxy"); err != nil {
			slog.Warn("Failed to restart mtproto-proxy after a Telegram config refresh", "error", err)
			return
		}
		slog.Info("Telegram MTProxy configuration refreshed, mtproto-proxy restarted")
	})

	go serveControl(ctx, sup, rebuild)

	slog.Info("Uncut Core daemon started successfully", "timezone", appCfg.Timezone, "domain", initialDomain)
	<-ctx.Done()
	slog.Info("Shutting down daemon...")
	return nil
}

type processManager interface {
	AddProcess(spec supervisor.ProcessSpec)
	EnsureProcess(spec supervisor.ProcessSpec) bool
	RemoveProcess(name string)
	Respec(spec supervisor.ProcessSpec) bool
	RestartProcess(name string) error
	SignalProcess(name string, sig os.Signal) error
	GetStatus() map[string]bool
}

func reloadNginxProc() error {
	slog.Info("Reloading nginx configuration")
	return exec.Command("nginx", "-s", "reload").Run()
}

// serveControl is the loopback listener: /healthz for probes, POST /reload for the commands that changed the store.
func serveControl(ctx context.Context, sup processManager, rebuild func(context.Context, []string, bool) error) {
	server := &http.Server{
		Addr:         DaemonAddr,
		Handler:      controlHandler(sup, rebuild),
		ReadTimeout:  5 * time.Second,
		WriteTimeout: 90 * time.Second,
	}
	go func() {
		<-ctx.Done()
		_ = server.Shutdown(context.Background())
	}()
	_ = server.ListenAndServe()
}

func controlHandler(sup processManager, rebuild func(context.Context, []string, bool) error) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		status := sup.GetStatus()
		allHealthy := true
		for _, running := range status {
			if !running {
				allHealthy = false
				break
			}
		}
		w.Header().Set("Content-Type", "application/json")
		if !allHealthy {
			w.WriteHeader(http.StatusServiceUnavailable)
		} else {
			w.WriteHeader(http.StatusOK)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"healthy":   allHealthy,
			"processes": status,
			"time":      time.Now().Format(time.RFC3339),
		})
	})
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

func register(sup processManager, settings config.Settings, opts setup.Options, logsDir string) {
	sup.AddProcess(singboxSpec(&settings, opts, logsDir))
	sup.AddProcess(supervisor.ProcessSpec{
		Name:    "nginx",
		Command: "nginx",
		Args:    []string{"-g", "daemon off;"},
	})
	if settings.LocalMTProtoEnabled() {
		sup.AddProcess(mtprotoSpec(&settings, logsDir))
	}
	if settings.WebProxyEnabled() {
		sup.AddProcess(tproxySpec(opts, logsDir))
	}
	if settings.DoHEnabled() {
		sup.AddProcess(corednsSpec(opts, logsDir))
	}
}

func reconcile(ctx context.Context, sup processManager, s config.Settings, opts setup.Options, logsDir string, changes setup.Changes, restart []string) error {
	return reconcileWith(ctx, sup, s, opts, logsDir, changes, restart, reloadNginxProc, ready)
}

func reconcileWith(ctx context.Context, sup processManager, s config.Settings, opts setup.Options, logsDir string, changes setup.Changes, restart []string, reloadNginx func() error, waitReady func(context.Context, processManager, string) error) error {
	wasRunning := sup.GetStatus()
	if sup.Respec(singboxSpec(&s, opts, logsDir)) && !slices.Contains(restart, "sing-box") {
		restart = append(restart, "sing-box")
	}
	if s.LocalMTProtoEnabled() {
		if sup.EnsureProcess(mtprotoSpec(&s, logsDir)) && !slices.Contains(restart, "mtproto-proxy") {
			restart = append(restart, "mtproto-proxy")
		}
	} else {
		sup.RemoveProcess("mtproto-proxy")
	}
	if s.WebProxyEnabled() {
		if sup.EnsureProcess(tproxySpec(opts, logsDir)) && !slices.Contains(restart, "tproxy-server") {
			restart = append(restart, "tproxy-server")
		}
	} else {
		sup.RemoveProcess("tproxy-server")
	}
	if s.DoHEnabled() {
		if sup.EnsureProcess(corednsSpec(opts, logsDir)) && !slices.Contains(restart, "coredns") {
			restart = append(restart, "coredns")
		}
	} else {
		sup.RemoveProcess("coredns")
	}

	if changes.TProxy && s.WebProxyEnabled() && wasRunning["tproxy-server"] && !slices.Contains(restart, "tproxy-server") {
		restart = append(restart, "tproxy-server")
	}
	if changes.CoreDNS && s.DoHEnabled() && wasRunning["coredns"] && !slices.Contains(restart, "coredns") {
		restart = append(restart, "coredns")
	}
	if changes.SingBox && !slices.Contains(restart, "sing-box") {
		if err := sup.SignalProcess("sing-box", syscall.SIGHUP); err != nil {
			slog.Warn("sing-box reload failed, restarting", "error", err)
			restart = append(restart, "sing-box")
		}
	}
	for _, name := range restart {
		if err := sup.RestartProcess(name); err != nil {
			return err
		}
	}
	if changes.Nginx {
		if err := reloadNginx(); err != nil {
			return fmt.Errorf("reload nginx: %w", err)
		}
	}
	return waitReady(ctx, sup, singboxSpec(&s, opts, logsDir).ProbeAddr)
}

func ready(ctx context.Context, sup processManager, addr string) error {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	var last error
	for {
		select {
		case <-ctx.Done():
			return fmt.Errorf("waiting for services (%v): %w", last, ctx.Err())
		case <-ticker.C:
		}
		last = nil
		for name, running := range sup.GetStatus() {
			if !running {
				last = fmt.Errorf("%s is down", name)
				break
			}
		}
		if last != nil {
			continue
		}
		if addr == "" {
			return nil
		}
		conn, err := (&net.Dialer{Timeout: time.Second}).DialContext(ctx, "tcp", addr)
		if err == nil {
			_ = conn.Close()
			return nil
		}
		last = err
	}
}
