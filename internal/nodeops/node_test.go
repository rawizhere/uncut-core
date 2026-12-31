package nodeops

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/rawizhere/uncut-core/internal/config"
)

func TestNodeClientLifecycle(t *testing.T) {
	ctx := context.Background()
	node, _, rel := newTestNode(t)

	view, err := node.AddClient(ctx, "alice", nil)
	if err != nil {
		t.Fatalf("AddClient: %v", err)
	}
	if view.Name != "alice" || view.UUID == "" || view.SubHash == "" || view.ProtocolsExplicit {
		t.Fatalf("unexpected view: %+v", view)
	}
	if len(rel.reloads) != 1 {
		t.Fatalf("expected 1 reload after add, got %d", len(rel.reloads))
	}

	// Explicit protocol allowlist and reset back to inherit.
	view, err = node.SetClientProtocols(ctx, "alice", []string{string(config.ProtoVLESSReality)})
	if err != nil {
		t.Fatalf("SetClientProtocols: %v", err)
	}
	if !view.ProtocolsExplicit || len(view.Protocols) != 1 || view.Protocols[0] != string(config.ProtoVLESSReality) {
		t.Fatalf("unexpected explicit protocols: %+v", view)
	}

	view, err = node.InheritClientProtocols(ctx, view.UUID)
	if err != nil {
		t.Fatalf("InheritClientProtocols: %v", err)
	}
	if view.ProtocolsExplicit || len(view.Protocols) != 0 {
		t.Fatalf("expected inherit reset: %+v", view)
	}

	// Disable and re-enable preserve UUID and SubHash.
	origSub := view.SubHash
	view, err = node.SetClientDisabled(ctx, "alice", true)
	if err != nil || !view.Disabled || view.SubHash != origSub {
		t.Fatalf("SetClientDisabled(true): %+v err=%v", view, err)
	}

	// Egress override validation and toggle.
	if _, err := node.SetClientEgress(ctx, "alice", "warp"); err == nil {
		t.Fatal("expected error for invalid client egress")
	}
	view, err = node.SetClientEgress(ctx, "alice", "direct")
	if err != nil || view.Egress != "direct" {
		t.Fatalf("SetClientEgress(direct): %+v err=%v", view, err)
	}
	view, err = node.SetClientEgress(ctx, "alice", "inherit")
	if err != nil || view.Egress != "" {
		t.Fatalf("SetClientEgress(inherit): %+v err=%v", view, err)
	}

	// RotateSub replaces token.
	view, err = node.RotateSub(ctx, "alice")
	if err != nil || view.SubHash == origSub {
		t.Fatalf("RotateSub: old=%s new=%s err=%v", origSub, view.SubHash, err)
	}

	// ListClients and DeleteClient.
	list, err := node.ListClients(ctx)
	if err != nil || len(list.Clients) != 1 || list.Domain != "node.example.com" {
		t.Fatalf("ListClients: %+v err=%v", list, err)
	}
	if err := node.DeleteClient(ctx, "alice"); err != nil {
		t.Fatalf("DeleteClient: %v", err)
	}
	list, err = node.ListClients(ctx)
	if err != nil || len(list.Clients) != 0 {
		t.Fatalf("expected empty list after delete, got %+v err=%v", list, err)
	}
}

func TestNodeSettingsMutations(t *testing.T) {
	ctx := context.Background()
	node, _, rel := newTestNode(t)

	if _, err := node.SetProtocols(ctx, []string{string(config.ProtoVLESSReality), string(config.ProtoHysteria2)}); err != nil {
		t.Fatalf("SetProtocols: %v", err)
	}
	if err := node.SetHysteria2Bandwidth(ctx, 100, 200); err != nil {
		t.Fatalf("SetHysteria2Bandwidth: %v", err)
	}
	if err := node.SetHysteria2Obfs(ctx, "salamander123"); err != nil {
		t.Fatalf("SetHysteria2Obfs: %v", err)
	}
	if err := node.SetHysteria2Obfs(ctx, "bad space"); err == nil {
		t.Fatal("expected error for whitespace in obfs password")
	}
	if applied, err := node.SetTLSPort(ctx, 8443); err != nil || applied != 8443 {
		t.Fatalf("SetTLSPort: applied=%d err=%v", applied, err)
	}
	if err := node.SetWebProxyEnabled(ctx, false); err != nil {
		t.Fatalf("SetWebProxyEnabled: %v", err)
	}
	if err := node.SetDoHEnabled(ctx, false); err != nil {
		t.Fatalf("SetDoHEnabled: %v", err)
	}
	if err := node.SetTelegramRoute(ctx, true); err != nil {
		t.Fatalf("SetTelegramRoute: %v", err)
	}
	rev1, err := node.SetRealitySNI(ctx, "www.example.org")
	if err != nil || rev1 == "" {
		t.Fatalf("SetRealitySNI: rev=%q err=%v", rev1, err)
	}
	rev2, err := node.RotatePaths(ctx)
	if err != nil || rev2 == "" || rev2 == rev1 {
		t.Fatalf("RotatePaths: rev1=%q rev2=%q err=%v", rev1, rev2, err)
	}

	s, err := node.LoadSettings()
	if err != nil {
		t.Fatalf("LoadSettings: %v", err)
	}
	if s.TLSPort != 8443 || s.WebProxyEnabled() || s.DoHEnabled() || !s.TelegramRoute || s.RealityServerName != "www.example.org" {
		t.Fatalf("unexpected persisted settings: %+v", s)
	}
	if len(rel.reloads) != 9 {
		t.Fatalf("expected 9 reloads, got %d", len(rel.reloads))
	}

	// Backup and restore round-trip.
	backupPath, err := node.ExportBackup()
	if err != nil || !strings.HasSuffix(backupPath, ".db") {
		t.Fatalf("ExportBackup: path=%q err=%v", backupPath, err)
	}
	if err := node.ImportBackup(ctx, backupPath); err != nil {
		t.Fatalf("ImportBackup: %v", err)
	}
	if err := node.ForceRebuild(ctx); err != nil || rel.forced != 1 {
		t.Fatalf("ForceRebuild: forced=%d err=%v", rel.forced, err)
	}

	// ChangeDomain rejects a domain colliding with MTProtoTLSDomain before ACME.
	node2, store2, _ := newTestNode(t)
	if err := store2.SetSetting(config.KeyMTProtoTLSDomain, "fake.example.com"); err != nil {
		t.Fatal(err)
	}
	if err := node2.ChangeDomain(ctx, "fake.example.com"); err == nil {
		t.Fatal("expected ChangeDomain collision error")
	}

	// protocols_explicit keeps legacy "true" for rollback compatibility.
	if _, err := node2.SetProtocols(ctx, []string{string(config.ProtoVLESSWS)}); err != nil {
		t.Fatal(err)
	}
	if got, _ := store2.GetSetting(config.KeyProtocolsExplicit); got != "true" {
		t.Fatalf("protocols_explicit = %q, want \"true\"", got)
	}
}

func TestNodeRejectsBadInput(t *testing.T) {
	ctx := t.Context()
	node, store, rel := newTestNode(t)
	for _, ip := range []string{"::1", "203.0.113", "0.0.0.0", "203.0.113.010"} {
		if _, err := node.SyncIP(ctx, ip); err == nil {
			t.Errorf("SyncIP accepted %q", ip)
		}
	}
	for _, domain := range []string{"", "bad domain", "a;b.example.com", "../x"} {
		if err := node.ChangeDomain(ctx, domain); err == nil {
			t.Errorf("ChangeDomain accepted %q", domain)
		}
	}

	// Resetting a port must not land the default inside the other range.
	if err := store.SetSetting(config.KeyHysteria2HopPorts, "45000:46000"); err != nil {
		t.Fatal(err)
	}
	if err := store.SetSetting(config.KeyAWGPort, "51820"); err != nil {
		t.Fatal(err)
	}
	if err := node.SetAmneziaWGPort(ctx, 0); err == nil {
		t.Error("AWG reset accepted an overlap with the hop range")
	}
	if len(rel.reloads) != 0 {
		t.Fatalf("rejected input caused reloads: %v", rel.reloads)
	}
}

func TestRotatePathsKeepsInheritedSNI(t *testing.T) {
	node, _, _ := newTestNode(t)
	if _, err := node.RotatePaths(t.Context()); err != nil {
		t.Fatal(err)
	}
	s, err := node.LoadSettings()
	if err != nil || s.Transport.RealityServerName != "" {
		t.Fatalf("stored SNI %q, err=%v", s.Transport.RealityServerName, err)
	}
}

func TestResetSingboxRollback(t *testing.T) {
	node, _, rel := newTestNode(t)
	bin := filepath.Join(node.opts.InstallDir, "bin", "sing-box")
	if err := os.MkdirAll(filepath.Dir(bin), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(bin, []byte("old"), 0o755); err != nil {
		t.Fatal(err)
	}
	rel.err = errors.New("no start")
	if removed, err := node.ResetSingbox(t.Context()); err == nil || removed {
		t.Fatalf("removed=%t err=%v", removed, err)
	}
	if data, err := os.ReadFile(bin); err != nil || string(data) != "old" || len(rel.reloads) != 2 {
		t.Fatalf("data=%q reloads=%v err=%v", data, rel.reloads, err)
	}
	rel.err = nil
	if removed, err := node.ResetSingbox(t.Context()); err != nil || !removed {
		t.Fatalf("removed=%t err=%v", removed, err)
	}
	if _, err := os.Stat(bin); !os.IsNotExist(err) {
		t.Fatal("override still present")
	}
}

func TestParseWARPRegistration(t *testing.T) {
	const key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	body := func(peer, v4, v6 string) string {
		return `{"config":{"client_id":"AAAA","peers":[{"public_key":"` + peer + `"}],"interface":{"addresses":{"v4":"` + v4 + `","v6":"` + v6 + `"}}}}`
	}
	if _, err := parseWARPRegistration(strings.NewReader(body(key, "172.16.0.2", "2606:4700::1")), "priv"); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{
		`{}`, body("", "172.16.0.2", "2606:4700::1"), body("short", "172.16.0.2", "2606:4700::1"),
		body(key, "", "2606:4700::1"), body(key, "172.16.0.2", "172.16.0.3"),
	} {
		if _, err := parseWARPRegistration(strings.NewReader(bad), "priv"); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
}

func TestGetInfoResolvesDefaultProtocols(t *testing.T) {
	node, _, _ := newTestNode(t)
	info, err := node.GetInfo()
	if err != nil {
		t.Fatalf("GetInfo: %v", err)
	}
	want := config.DefaultProtocolNames()
	if !slices.Equal(info.Protocols, want) {
		t.Fatalf("info.Protocols = %v, want %v", info.Protocols, want)
	}
}
