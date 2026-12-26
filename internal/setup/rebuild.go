package setup

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"

	"github.com/rawizhere/uncut-core/internal/config"
	"github.com/rawizhere/uncut-core/internal/db"
	"github.com/rawizhere/uncut-core/internal/nginx"
	"github.com/rawizhere/uncut-core/internal/singbox"
	"github.com/rawizhere/uncut-core/internal/tproxy"
	"github.com/rawizhere/uncut-core/internal/updater"
)

type Snapshot struct {
	Settings config.Settings
	Clients  []config.Client
	HasCert  bool
	revision []byte
	applied  []byte
}

func (s Snapshot) Applied() bool { return bytes.Equal(s.revision, s.applied) }

// CertPending reports that an earlier apply used a different certificate pair than the one on disk now.
func (s Snapshot) CertPending() bool {
	return s.HasCert && len(s.applied) > 0 && certHash(s.revision) != certHash(s.applied)
}

func certHash(revision []byte) string {
	hash, _, _ := bytes.Cut(revision, []byte(" "))
	return string(hash)
}

func ReadSnapshot(ctx context.Context, store *db.Store, opts Options) (Snapshot, error) {
	values, clients, err := store.Snapshot(ctx)
	if err != nil {
		return Snapshot{}, err
	}
	s, err := config.ParseSettings(values, opts.LogLevel)
	if err != nil {
		return Snapshot{}, err
	}
	cert := sha256.New()
	certPath, keyPath := config.CertPaths(opts.InstallDir, s.Domain)
	hasCert := true
	for _, item := range []struct {
		ext  string
		path string
	}{{".crt", certPath}, {".key", keyPath}} {
		data, err := os.ReadFile(item.path)
		if err != nil {
			if !errors.Is(err, os.ErrNotExist) {
				return Snapshot{}, err
			}
			hasCert = false
		}
		cert.Write(fmt.Appendf(nil, "%s:%d:", item.ext, len(data)))
		cert.Write(data)
	}
	state := sha256.New()
	if err := json.NewEncoder(state).Encode([]any{values, clients}); err != nil {
		return Snapshot{}, err
	}
	applied, err := os.ReadFile(filepath.Join(opts.DataDir, "applied.rev"))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return Snapshot{}, err
	}
	return Snapshot{Settings: s, Clients: clients, HasCert: hasCert, revision: fmt.Appendf(nil, "%x %x\n", cert.Sum(nil), state.Sum(nil)), applied: applied}, nil
}

// CorefilePath returns the rendered CoreDNS config path under installDir.
func CorefilePath(installDir string) string {
	return filepath.Join(installDir, "coredns", "Corefile")
}

// RenderCorefile renders the CoreDNS Corefile from node settings.
func RenderCorefile(s config.Settings) []byte {
	upstreams := strings.Join(s.CoreDNSUpstreams(), " ")
	return fmt.Appendf(nil, `# Managed by raw; edit via raw set-dns.
https://.:%d {
    bind 127.0.0.1
    forward . %s {
        policy round_robin
        health_check 60s
    }
    cache 300
    errors
}
`, config.Ports.DoH, upstreams)
}

type Changes struct{ SingBox, Nginx, TProxy, CoreDNS bool }
type Activate func(config.Settings, Changes) error

func RebuildAll(ctx context.Context, store *db.Store, opts Options, force Changes, activate Activate, restore func() error) error {
	snap, err := ReadSnapshot(ctx, store, opts)
	if err != nil {
		return err
	}
	s := snap.Settings
	ruleDir := opts.RuleSetDir
	if ruleDir == "" {
		ruleDir = singbox.RuleSetDir
	}
	sb, err := singbox.GenerateConfig(s, snap.Clients, singbox.RenderOptions{
		InstallDir: opts.InstallDir,
		HasCert:    snap.HasCert,
		RuleSetPath: func(tag string) string {
			p := filepath.Join(ruleDir, tag+".srs")
			if _, statErr := os.Stat(p); statErr == nil {
				return p
			}
			return ""
		},
	})
	if err != nil {
		return fmt.Errorf("render sing-box: %w", err)
	}
	for _, dir := range []string{opts.SubsDir, opts.LogDir, opts.WebRoot} {
		if dir != "" {
			if err := os.MkdirAll(dir, 0o755); err != nil {
				return fmt.Errorf("create %s: %w", dir, err)
			}
		}
	}
	ng, err := nginx.Files(nginxRenderOptions(s, opts, snap.HasCert))
	if err != nil {
		return fmt.Errorf("render nginx: %w", err)
	}
	var tp map[string][]byte
	if s.WebProxyEnabled() {
		if err := tproxy.EnsureRuntimeFiles(opts.InstallDir, opts.TProxyPublicDir); err != nil {
			return fmt.Errorf("prepare tproxy: %w", err)
		}
		tp, err = tproxy.Files(opts.InstallDir, s.Domain, s.WebProxySecret, s.WebProxyBackend(), opts.TProxyPublicDir)
		if err != nil {
			return fmt.Errorf("render tproxy: %w", err)
		}
	}
	var cd map[string][]byte
	if s.DoHEnabled() {
		cf := CorefilePath(opts.InstallDir)
		cd = map[string][]byte{cf: RenderCorefile(s)}
	}
	var stale []string
	if tp == nil {
		stale = append(stale, filepath.Join(opts.InstallDir, "tproxy", "config.json"), filepath.Join(opts.InstallDir, "tproxy", "profiles.json"))
	}
	if cd == nil {
		stale = append(stale, CorefilePath(opts.InstallDir))
	}
	path := filepath.Join(opts.InstallDir, "config.json")
	checkSB := func() error { return run(ctx, updater.SingBoxBin(opts.InstallDir), "check", "-c", path) }
	if opts.CheckSingBox != nil {
		checkSB = func() error { return opts.CheckSingBox(ctx, path) }
	}
	checkNG := func() error { return run(ctx, "nginx", "-t") }
	if opts.CheckNginx != nil {
		checkNG = func() error { return opts.CheckNginx(ctx) }
	}
	plan := rendered{
		force:    force,
		checkAll: restore == nil,
		sb:       map[string][]byte{path: sb}, ng: ng, tp: tp, cd: cd, stale: stale,
		checkSB: checkSB,
		checkNG: checkNG,
	}
	return plan.commit(snap, opts, activate, restore)
}

type rendered struct {
	force            Changes
	checkAll         bool
	sb, ng, tp, cd   map[string][]byte
	stale            []string
	checkSB, checkNG func() error
}

func (p rendered) commit(snap Snapshot, opts Options, activate Activate, restore func() error) (err error) {
	var files journal
	started := false
	defer func() {
		if err == nil {
			return
		}
		err = errors.Join(err, files.rollback())
		if started && restore != nil {
			if e := restore(); e != nil {
				err = errors.Join(err, fmt.Errorf("restore services: %w", e))
			}
		}
	}()
	sb, err := files.write(p.sb, 0600)
	if err != nil {
		return err
	}
	ng, err := files.write(p.ng, 0644)
	if err != nil {
		return err
	}
	tp, err := files.write(p.tp, 0600)
	if err != nil {
		return err
	}
	cd, err := files.write(p.cd, 0644)
	if err != nil {
		return err
	}
	tlsChanged := certHash(snap.revision) != certHash(snap.applied)
	sb = sb || tlsChanged || p.force.SingBox
	ng = ng || tlsChanged || p.force.Nginx
	if sb || p.checkAll {
		if err = p.checkSB(); err != nil {
			return fmt.Errorf("check sing-box: %w", err)
		}
	}
	if ng || p.checkAll {
		if err = p.checkNG(); err != nil {
			return fmt.Errorf("check nginx: %w", err)
		}
	}
	started = true
	changes := Changes{SingBox: sb, Nginx: ng, TProxy: tp || p.force.TProxy, CoreDNS: cd || p.force.CoreDNS}
	if err = activate(snap.Settings, changes); err != nil {
		return fmt.Errorf("activate services: %w", err)
	}
	if err = files.publish(opts.SubsDir, snap.Settings, snap.Clients); err != nil {
		return fmt.Errorf("publish subscriptions: %w", err)
	}
	// Removed only now: a failed activation must still find the files the old processes run on.
	for _, path := range p.stale {
		if err = files.remove(path); err != nil {
			return fmt.Errorf("remove stale config: %w", err)
		}
	}
	if err = files.replace(filepath.Join(opts.DataDir, "applied.rev"), snap.revision, 0600); err != nil {
		return err
	}
	slog.Info("Applied configuration", "clients", len(snap.Clients), "files_changed", len(files), "sing_box_changed", changes.SingBox, "nginx_changed", changes.Nginx)
	return nil
}
