package setup

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/rawizhere/uncut-core/internal/config"
	"github.com/rawizhere/uncut-core/internal/db"
	"github.com/rawizhere/uncut-core/internal/transport"
)

func token(i int) string { return fmt.Sprintf("%032x", i) }

func fixture(t testing.TB, n int) (Snapshot, Options, rendered) {
	t.Helper()
	root := t.TempDir()
	opts := DefaultOptions(root, root)
	opts.SubsDir = t.TempDir()
	snap := Snapshot{
		Settings: config.Settings{
			Domain: "example.org", Transport: transport.Generate(),
			Protocols: []string{string(config.ProtoVLESSWS)},
		},
		revision: []byte("cert new"), applied: []byte("cert old"),
	}
	for i := range n {
		name := fmt.Sprintf("client%d", i)
		snap.Clients = append(snap.Clients, config.Client{Name: name, SubHash: token(i), UUID: name})
	}
	ok := func() error { return nil }
	plan := rendered{
		sb:      map[string][]byte{filepath.Join(root, "sb"): []byte("new")},
		ng:      map[string][]byte{filepath.Join(root, "ng"): []byte("new")},
		checkSB: ok, checkNG: ok,
	}
	return snap, opts, plan
}

func TestRollback(t *testing.T) {
	for _, stage := range []string{"nginx", "activate", "publish", "revision"} {
		t.Run(stage, func(t *testing.T) {
			snap, opts, p := fixture(t, 1)
			sb := filepath.Join(opts.DataDir, "sb")
			old := filepath.Join(opts.SubsDir, "old")
			sub := filepath.Join(opts.SubsDir, token(0))
			for _, path := range []string{sb, old} {
				if err := os.WriteFile(path, []byte("old"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			failure := errors.New("failed")
			switch stage {
			case "nginx":
				p.checkNG = func() error { return failure }
			case "publish":
				snap.Clients = append(snap.Clients, snap.Clients[0])
			case "revision":
				if err := os.Mkdir(filepath.Join(opts.DataDir, "applied.rev"), 0700); err != nil {
					t.Fatal(err)
				}
			}
			activated, restored := false, false
			activate := func(config.Settings, Changes) error {
				activated = true
				if _, err := os.Stat(sub); !os.IsNotExist(err) {
					t.Fatal("subscription published before activation")
				}
				if stage == "activate" {
					return failure
				}
				return nil
			}
			restore := func() error {
				restored = true
				data, err := os.ReadFile(sb)
				if err != nil || string(data) != "old" {
					t.Fatal("services restored before files")
				}
				return nil
			}
			err := p.commit(snap, opts, activate, restore)
			if err == nil || activated != (stage != "nginx") || restored != activated {
				t.Fatalf("err=%v activated=%t restored=%t", err, activated, restored)
			}
			for _, path := range []string{sb, old} {
				data, err := os.ReadFile(path)
				if err != nil || string(data) != "old" {
					t.Fatalf("lost previous file %s", path)
				}
			}
			for _, path := range []string{sub, filepath.Join(opts.DataDir, "ng")} {
				if _, err := os.Stat(path); !os.IsNotExist(err) {
					t.Fatalf("unexpected file %s", path)
				}
			}
		})
	}
}

func TestReapply(t *testing.T) {
	snap, opts, p := fixture(t, 1)
	var got Changes
	activate := func(_ config.Settings, c Changes) error { got = c; return nil }
	commit := func() {
		t.Helper()
		if err := p.commit(snap, opts, activate, func() error { return nil }); err != nil {
			t.Fatal(err)
		}
		snap.applied = snap.revision
	}
	commit()
	if !got.Nginx || !got.SingBox {
		t.Fatal(got)
	}
	path := filepath.Join(opts.SubsDir, token(0))
	before, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	commit()
	after, err := os.Stat(path)
	if err != nil || !os.SameFile(before, after) || got != (Changes{}) {
		t.Fatal("unchanged rebuild wrote subscriptions or requested reload")
	}
	p.force = Changes{SingBox: true}
	commit()
	if got != (Changes{SingBox: true}) {
		t.Fatal("explicit restart lost", got)
	}
	p.force = Changes{}
	snap.revision = []byte("renewed new")
	commit()
	if !got.Nginx || !got.SingBox {
		t.Fatal("TLS renewal skipped")
	}
}

func TestSnapshotDuringApply(t *testing.T) {
	_, opts, p := fixture(t, 0)
	store, err := db.New(filepath.Join(opts.DataDir, "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	if err := store.SetSetting("domain", "example.org"); err != nil {
		t.Fatal(err)
	}
	if err := SaveTransport(store, transport.Generate()); err != nil {
		t.Fatal(err)
	}
	read := func() Snapshot {
		snap, err := ReadSnapshot(t.Context(), store, opts)
		if err != nil {
			t.Fatal(err)
		}
		return snap
	}
	if err := p.commit(read(), opts, func(config.Settings, Changes) error { return nil }, nil); err != nil {
		t.Fatal(err)
	}
	if !read().Applied() {
		t.Fatal("expected current revision")
	}
	if err := os.MkdirAll(opts.CertsDir(), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(opts.CertsDir(), "example.org.crt"), []byte("renewed"), 0600); err != nil {
		t.Fatal(err)
	}
	if read().Applied() {
		t.Fatal("certificate change not detected")
	}
	activate := func(_ config.Settings, changes Changes) error {
		if !changes.SingBox || !changes.Nginx {
			t.Fatal("missing TLS reload")
		}
		return store.AddClient(config.Client{Name: "late", UUID: "later", SubHash: token(7)})
	}
	if err := p.commit(read(), opts, activate, nil); err != nil {
		t.Fatal(err)
	}
	if snap := read(); snap.Applied() || len(snap.Clients) != 1 {
		t.Fatal("later change must be pending")
	}
	if _, err := os.Stat(filepath.Join(opts.SubsDir, token(7))); !os.IsNotExist(err) {
		t.Fatal("mixed snapshots")
	}
}

func TestPublishCreatesSubsDir(t *testing.T) {
	snap, opts, p := fixture(t, 1)
	missing := filepath.Join(t.TempDir(), "nested", "subs")
	opts.SubsDir = missing

	if err := p.commit(snap, opts, func(config.Settings, Changes) error { return nil }, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(missing, token(0))); err != nil {
		t.Fatalf("expected subscription file in created SubsDir: %v", err)
	}
}

func TestRenderCorefile(t *testing.T) {
	def := string(RenderCorefile(config.Settings{}))
	if !strings.Contains(def, "forward . tls://9.9.9.9 tls://8.8.8.8 tls://1.1.1.1 {") {
		t.Fatalf("unexpected default Corefile:\n%s", def)
	}
	custom := string(RenderCorefile(config.Settings{DNSUpstreams: []string{"tls://9.9.9.9"}}))
	if !strings.Contains(custom, "forward . tls://9.9.9.9 {") {
		t.Fatalf("unexpected custom Corefile:\n%s", custom)
	}
}

func TestRebuildAllEndToEnd(t *testing.T) {
	root := t.TempDir()
	store, err := db.New(filepath.Join(root, "uncut.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()

	if err := store.SetSettings(map[string]string{
		config.KeyDomain:         "node.example.com",
		config.KeyWebProxySecret: "0123456789abcdef0123456789abcdef",
		config.KeyProtocols:      string(config.ProtoVLESSWS) + "," + string(config.ProtoVLESSReality),
	}); err != nil {
		t.Fatal(err)
	}
	if err := SaveTransport(store, transport.Generate()); err != nil {
		t.Fatal(err)
	}
	if err := store.AddClient(config.Client{UUID: "u1", Name: "alice", SubHash: token(1)}); err != nil {
		t.Fatal(err)
	}

	var sbChecks, ngChecks int
	opts := Options{
		DataDir:            filepath.Join(root, "data"),
		InstallDir:         filepath.Join(root, "install"),
		WebRoot:            filepath.Join(root, "www"),
		SubsDir:            filepath.Join(root, "subs"),
		LogDir:             filepath.Join(root, "logs"),
		NginxConfDir:       filepath.Join(root, "nginx", "conf.d"),
		NginxStreamConfDir: filepath.Join(root, "nginx", "stream-conf.d"),
		TProxyPublicDir:    filepath.Join(root, "tproxy-site"),
		RuleSetDir:         filepath.Join(root, "rules"),
		CheckSingBox: func(_ context.Context, cfgPath string) error {
			sbChecks++
			if _, err := os.Stat(cfgPath); err != nil {
				return err
			}
			return nil
		},
		CheckNginx: func(_ context.Context) error {
			ngChecks++
			return nil
		},
	}

	var activated Changes
	err = RebuildAll(t.Context(), store, opts, Changes{}, func(_ config.Settings, c Changes) error {
		activated = c
		return nil
	}, nil)
	if err != nil {
		t.Fatalf("RebuildAll: %v", err)
	}
	if sbChecks != 1 || ngChecks != 1 {
		t.Fatalf("expected 1 check each, got sb=%d ng=%d", sbChecks, ngChecks)
	}
	if !activated.SingBox || !activated.Nginx || !activated.TProxy || !activated.CoreDNS {
		t.Fatalf("expected all services changed on initial rebuild, got %+v", activated)
	}
	for _, want := range []string{
		filepath.Join(opts.InstallDir, "config.json"),
		filepath.Join(opts.NginxConfDir, "uncut.conf"),
		filepath.Join(opts.NginxStreamConfDir, "uncut-stream.conf"),
		filepath.Join(opts.InstallDir, "tproxy", "config.json"),
		CorefilePath(opts.InstallDir),
		filepath.Join(opts.SubsDir, token(1)),
		filepath.Join(opts.DataDir, "applied.rev"),
	} {
		if _, err := os.Stat(want); err != nil {
			t.Errorf("expected rendered file %s: %v", want, err)
		}
	}
	snap, err := ReadSnapshot(t.Context(), store, opts)
	if err != nil || !snap.Applied() {
		t.Fatalf("expected snapshot applied after RebuildAll: applied=%v err=%v", snap.Applied(), err)
	}

	// Disabling the bridge and DoH drops their rendered files.
	if err := store.SetSettings(map[string]string{config.KeyWebProxyDisabled: "true", config.KeyDoHDisabled: "true"}); err != nil {
		t.Fatal(err)
	}
	// The second pass has nothing left to remove and must still succeed.
	for range 2 {
		if err := RebuildAll(t.Context(), store, opts, Changes{}, func(config.Settings, Changes) error { return nil }, nil); err != nil {
			t.Fatal(err)
		}
	}
	for _, gone := range []string{filepath.Join(opts.InstallDir, "tproxy", "config.json"), filepath.Join(opts.InstallDir, "tproxy", "profiles.json"), CorefilePath(opts.InstallDir)} {
		if _, err := os.Stat(gone); !os.IsNotExist(err) {
			t.Errorf("stale file %s: %v", gone, err)
		}
	}
}

func TestStaleRollback(t *testing.T) {
	snap, opts, p := fixture(t, 0)
	stale := filepath.Join(opts.DataDir, "stale")
	if err := os.WriteFile(stale, []byte("old"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(opts.DataDir, "applied.rev"), 0700); err != nil {
		t.Fatal(err)
	}
	p.stale = []string{stale}
	if err := p.commit(snap, opts, func(config.Settings, Changes) error { return nil }, nil); err == nil {
		t.Fatal("expected a revision write error")
	}
	if data, err := os.ReadFile(stale); err != nil || string(data) != "old" {
		t.Fatalf("stale file not restored: %q %v", data, err)
	}
}

func TestPublishRejectsBadTokens(t *testing.T) {
	for _, bad := range []string{"", ".", "../escape", "short", strings.Repeat("A", 32), strings.Repeat("a", 33)} {
		snap, opts, _ := fixture(t, 1)
		snap.Clients[0].SubHash = bad
		var j journal
		if err := j.publish(opts.SubsDir, snap.Settings, snap.Clients); err == nil || len(j) != 0 {
			t.Errorf("token %q: err=%v writes=%d", bad, err, len(j))
		}
	}
}

func TestCertPending(t *testing.T) {
	for _, tc := range []struct {
		applied string
		cert    bool
		want    bool
	}{{"", true, false}, {"new x", true, false}, {"old x", true, true}, {"old x", false, false}} {
		snap := Snapshot{revision: []byte("new y"), applied: []byte(tc.applied), HasCert: tc.cert}
		if got := snap.CertPending(); got != tc.want {
			t.Errorf("%+v: got %t", tc, got)
		}
	}
}

func BenchmarkSubscriptions(b *testing.B) {
	for _, n := range []int{100, 1000} {
		for _, change := range []bool{false, true} {
			b.Run(fmt.Sprintf("clients=%d/change=%t", n, change), func(b *testing.B) {
				snap, opts, _ := fixture(b, n)
				var j journal
				if err := j.publish(opts.SubsDir, snap.Settings, snap.Clients); err != nil {
					b.Fatal(err)
				}
				writes := 0
				for b.Loop() {
					if change {
						snap.Clients[0].Name += "x"
						if len(snap.Clients[0].Name) > 8 {
							snap.Clients[0].Name = "client0"
						}
					}
					j = j[:0]
					if err := j.publish(opts.SubsDir, snap.Settings, snap.Clients); err != nil {
						b.Fatal(err)
					}
					writes += len(j)
				}
				b.ReportMetric(float64(writes)/float64(b.N), "writes/op")
			})
		}
	}
}
