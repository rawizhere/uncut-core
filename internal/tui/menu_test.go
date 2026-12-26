package tui

import (
	"slices"
	"testing"

	"github.com/rawizhere/uncut-core/internal/config"
)

func TestClientSelection(t *testing.T) {
	ws, hy2 := string(config.ProtoVLESSWS), string(config.ProtoHysteria2)
	server := []string{ws}
	// An inheriting client can carry an old snapshot; the server set wins.
	if got := clientSelection(config.Client{Protocols: []string{hy2}}, server); !slices.Equal(got, []string{ws}) {
		t.Fatalf("inheriting client: %v", got)
	}
	if got := clientSelection(config.Client{Disabled: true}, server); !slices.Equal(got, []string{ws}) {
		t.Fatalf("disabled client: %v", got)
	}
	// Dropping hy2 here would lose it on the next save.
	got := clientSelection(config.Client{Protocols: []string{ws, hy2}, ProtocolsExplicit: true}, server)
	if len(got) != 2 || !sameProtocols(got, []string{hy2, ws}) {
		t.Fatalf("explicit client: %v", got)
	}
	if sameProtocols([]string{ws}, []string{hy2}) {
		t.Fatal("different sets compare equal")
	}
	// A node with no stored list runs the defaults, so the editor must show them checked.
	if got := protocolSelection(config.ResolveProtocols(nil)); len(got) != len(config.DefaultProtocols) {
		t.Fatalf("unset server list: %v", got)
	}
}
