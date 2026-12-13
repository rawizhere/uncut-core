package nodeops

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/rawizhere/uncut-core/internal/config"
	"github.com/rawizhere/uncut-core/internal/core"
	"github.com/rawizhere/uncut-core/internal/setup"
	"github.com/rawizhere/uncut-core/internal/transport"
)

func TestSubscriptionCheck(t *testing.T) {
	s := config.Settings{SubsDir: t.TempDir(), Transport: transport.Generate(), Domain: "example.org"}
	c := config.Client{Name: "test", SubHash: "token"}
	snap := setup.Snapshot{Settings: s, Clients: []config.Client{c}}
	path := filepath.Join(s.SubsDir, c.SubHash)
	for _, data := range []string{"bad", core.GenerateSubscriptionPayload(c, s)} {
		if err := os.WriteFile(path, []byte(data), 0644); err != nil {
			t.Fatal(err)
		}
		if got := checkSubscriptions(snap); got.Pass != (data != "bad") {
			t.Fatal(got)
		}
	}
	if err := os.Rename(path, path+"-old"); err != nil {
		t.Fatal(err)
	}
	if checkSubscriptions(snap).Pass {
		t.Fatal("wrong file with matching count")
	}
}
