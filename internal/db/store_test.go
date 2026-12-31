package db

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/rawizhere/uncut-core/internal/transport"
	"os"
	"path/filepath"
	"testing"

	"github.com/rawizhere/uncut-core/internal/config"
)

func TestSnapshotWithConcurrentWriter(t *testing.T) {
	path := filepath.Join(t.TempDir(), "node.db")
	open := func() *Store {
		store, err := New(path)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = store.Close() })
		return store
	}
	reader, writer := open(), open()
	if err := writer.SetSetting("tag", "0"); err != nil {
		t.Fatal(err)
	}
	if err := writer.AddClient(config.Client{UUID: "a", Name: "0"}); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		for i := 1; i <= 100; i++ {
			tx, err := writer.db.Begin()
			if err != nil {
				done <- err
				return
			}
			value := fmt.Sprint(i)
			if _, err = tx.Exec("UPDATE settings SET value=? WHERE key='tag'", value); err == nil {
				_, err = tx.Exec("UPDATE clients SET name=?", value)
			}
			if err != nil {
				_ = tx.Rollback()
				done <- err
				return
			}
			if err = tx.Commit(); err != nil {
				done <- err
				return
			}
		}
		done <- nil
	}()
	for range 100 {
		values, clients, err := reader.Snapshot(t.Context())
		if err != nil || len(clients) != 1 || values["tag"] != clients[0].Name {
			t.Errorf("inconsistent read: %v", err)
			break
		}
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func testStore(t *testing.T) *Store {
	t.Helper()
	s, err := New(filepath.Join(t.TempDir(), "uncut.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func TestClientWrites(t *testing.T) {
	s := testStore(t)
	ctx := t.Context()
	c := config.Client{UUID: "u", Name: "alice", SubHash: "token"}
	if err := s.InsertClient(ctx, c); err != nil {
		t.Fatal(err)
	}
	for _, duplicate := range []config.Client{{UUID: "v", Name: "alice", SubHash: "other"}, {UUID: "w", Name: "bob", SubHash: "token"}} {
		if err := s.InsertClient(ctx, duplicate); err == nil {
			t.Fatal("duplicate accepted")
		}
	}
	c.Disabled = true
	if err := s.UpdateClient(ctx, c); err != nil {
		t.Fatal(err)
	}
	got, err := s.GetClientByName(ctx, c.Name)
	if err != nil || !got.Disabled {
		t.Fatal("update lost", err)
	}
	if n, err := s.CountClients(ctx); err != nil || n != 1 {
		t.Fatal(n, err)
	}
	other, err := New(s.path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = other.Close() }()
	done := make(chan error, 1)
	go func() { done <- other.DeleteClient(c.UUID) }()
	if err := s.UpdateClient(ctx, c); err != nil && !errors.Is(err, sql.ErrNoRows) {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if err := s.UpdateClient(ctx, c); !errors.Is(err, sql.ErrNoRows) {
		t.Fatal(err)
	}
	if n, err := s.CountClients(ctx); err != nil || n != 0 {
		t.Fatal("deleted client resurrected", err)
	}
}

func TestCorruptClient(t *testing.T) {
	s := testStore(t)
	if err := s.InsertClient(t.Context(), config.Client{UUID: "u", Name: "a"}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec("UPDATE clients SET protocols='{'"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.GetClients(); err == nil {
		t.Fatal("corrupt protocols accepted")
	}
}

func TestBackupAndRestore(t *testing.T) {
	s := testStore(t)
	tr, err := json.Marshal(transport.Generate())
	if err != nil {
		t.Fatal(err)
	}
	if err = s.SetSettings(map[string]string{config.KeyDomain: "node.example.com", config.KeyTransport: string(tr), config.KeyRealityPrivateKey: "private", config.KeyRealityPublicKey: "public"}); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	backup := filepath.Join(dir, "backup.db")
	if err = s.Backup(backup); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{backup, s.path} {
		info, err := os.Stat(path)
		if err != nil || info.Mode().Perm() != 0600 {
			t.Fatal("expected 0600", err)
		}
	}
	if err = s.SetSetting(config.KeyDomain, "live.example.com"); err != nil {
		t.Fatal(err)
	}
	for name, q := range map[string]string{"empty": "", "unrelated": "CREATE TABLE unrelated(a); PRAGMA user_version=1", "future": "PRAGMA user_version=999", "missing": "DELETE FROM settings WHERE key='transport'", "malformed": "INSERT INTO clients(uuid,name,password,sub_hash,protocols) VALUES('u','a','','abc','{')"} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(dir, name)
			if name == "empty" {
				if err := os.WriteFile(path, nil, 0600); err != nil {
					t.Fatal(err)
				}
			} else {
				if name != "unrelated" {
					if err := s.Backup(path); err != nil {
						t.Fatal(err)
					}
				}
				db, err := sql.Open("sqlite", path)
				if err != nil {
					t.Fatal(err)
				}
				if _, err = db.Exec(q); err != nil {
					t.Fatal(err)
				}
				if err = db.Close(); err != nil {
					t.Fatal(err)
				}
			}
			if err := s.Restore(path); err == nil {
				t.Fatal("accepted invalid backup")
			}
			if v, err := s.GetSetting(config.KeyDomain); err != nil || v != "live.example.com" {
				t.Fatal("live data changed", err)
			}
		})
	}
	if err = s.Restore(backup); err != nil {
		t.Fatal(err)
	}
	if v, err := s.GetSetting(config.KeyDomain); err != nil || v != "node.example.com" {
		t.Fatal("restore failed", err)
	}
}

func TestWriteClientNilAWGStoredEmpty(t *testing.T) {
	path := filepath.Join(t.TempDir(), "node.db")
	s, err := New(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()

	c := config.Client{
		UUID:     "00000000-0000-0000-0000-000000000001",
		Name:     "noawg",
		Password: "secret",
		SubHash:  "subhash",
	}
	if err := s.InsertClient(t.Context(), c); err != nil {
		t.Fatalf("InsertClient: %v", err)
	}
	var rawAWG string
	if err := s.db.QueryRow("SELECT awg FROM clients WHERE uuid = ?", c.UUID).Scan(&rawAWG); err != nil {
		t.Fatalf("query raw awg: %v", err)
	}
	if rawAWG != "" {
		t.Fatalf("raw awg = %q, want empty string", rawAWG)
	}
	got, err := s.GetClientByUUID(c.UUID)
	if err != nil || got.AWG != nil {
		t.Fatalf("GetClientByUUID: err=%v awg=%v", err, got.AWG)
	}
}
