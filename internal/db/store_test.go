package db

import (
	"fmt"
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
