package nodeops

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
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

func corednsSpec(logsDir string) supervisor.ProcessSpec {
	return supervisor.ProcessSpec{
		Name:    "coredns",
		Command: "coredns",
		Args:    []string{"-conf", "/etc/coredns/Corefile"},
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
	switch {
	case settings.Upstream != "" || settings.Egress != "":
		spec.ProbeAddr = net.JoinHostPort("127.0.0.1", strconv.Itoa(config.Ports.EgressProbe))
	case slices.Contains(settings.Protocols, string(config.ProtoXHTTPStealth)):
		spec.ProbeAddr = net.JoinHostPort("127.0.0.1", strconv.Itoa(config.Ports.XHTTP))
	case slices.Contains(settings.Protocols, string(config.ProtoVLESSWS)):
		spec.ProbeAddr = net.JoinHostPort("127.0.0.1", strconv.Itoa(config.Ports.WS))
	case slices.Contains(settings.Protocols, string(config.ProtoVLESSHTTPUpgrade)):
		spec.ProbeAddr = net.JoinHostPort("127.0.0.1", strconv.Itoa(config.Ports.Upgrade))
	case slices.Contains(settings.Protocols, string(config.ProtoVLESSGRPC)):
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
	sup.AddProcess(singboxSpec(&settings, opts, logsDir))
	sup.AddProcess(supervisor.ProcessSpec{
		Name:    "nginx",
		Command: "nginx",
		Args:    []string{"-g", "daemon off;"},
	})
	// The FakeTLS branch is sing-box's mtproxy inbound, applied by the sing-box reload; these two only serve the Telegram web proxy bridge.
	if settings.LocalMTProtoEnabled() {
		sup.AddProcess(mtprotoSpec(&settings, logsDir))
	}
	if settings.WebProxyEnabled() {
		sup.AddProcess(tproxySpec(opts, logsDir))
	}
	// CoreDNS serves the private DoH endpoint on loopback; exit nodes can disable it via raw set-doh --off to save RAM.
	if settings.DoHEnabled() {
		sup.AddProcess(corednsSpec(logsDir))
	}

	// rebuild is the one write path: commands reach it through /reload, the ACME loop after an issuance. It re-reads the settings, so the specs follow sync-ip, set-sni, set-protocols and set-webproxy.
	var mu sync.Mutex
	rebuild := func(ctx context.Context, restart []string) error {
		mu.Lock()
		defer mu.Unlock()
		if err := setup.RebuildAll(ctx, store, sup, opts); err != nil {
			return err
		}
		s, err := setup.Load(store, opts)
		if err != nil {
			return err
		}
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
			if sup.EnsureProcess(corednsSpec(logsDir)) && !slices.Contains(restart, "coredns") {
				restart = append(restart, "coredns")
			}
		} else {
			sup.RemoveProcess("coredns")
		}
		for _, name := range restart {
			if err := sup.RestartProcess(name); err != nil {
				return err
			}
		}
		return nil
	}

	// The first pass renders only; a failed check keeps the configs on disk instead of taking the whole node down.
	if err := setup.RebuildAll(ctx, store, nil, opts); err != nil {
		slog.Error("Initial render failed, starting with the configs on disk", "error", err)
	}

	sup.StartAll()
	defer sup.StopAll()

	// Bridge failure modes look identical from outside; this logs which.
	if settings.WebProxyEnabled() {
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

	go acme.Maintain(ctx, func() (*acme.Manager, error) {
		s, err := setup.Load(store, opts)
		if err != nil {
			return nil, err
		}
		return acme.New(s.Domain, s.Email, opts.CertsDir(), opts.WebRoot), nil
	}, func() {
		// The ssl server and the hysteria2 inbound exist only once a cert does.
		if err := rebuild(ctx, nil); err != nil {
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

	slog.Info("Uncut Core daemon started successfully", "timezone", appCfg.Timezone, "domain", settings.Domain)
	<-ctx.Done()
	slog.Info("Shutting down daemon...")
	return nil
}

// serveControl is the loopback listener: /healthz for probes, POST /reload for the commands that changed the store.
func serveControl(ctx context.Context, sup *supervisor.Supervisor, rebuild func(context.Context, []string) error) {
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
		if err := rebuild(r.Context(), restart); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	server := &http.Server{
		Addr:        setup.DaemonAddr,
		Handler:     mux,
		ReadTimeout: 5 * time.Second,
		// A reload runs the config checks and may wait out a child restart.
		WriteTimeout: 90 * time.Second,
	}
	go func() {
		<-ctx.Done()
		_ = server.Shutdown(context.Background())
	}()
	_ = server.ListenAndServe()
}
