package tproxy

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func TestProbeBridgeRedactsCapability(t *testing.T) {
	secretURL := "http://127.0.0.1:1/?bridge=super-secret-cap-token"
	_, err := probeBridge(context.Background(), "example.com", secretURL)
	if err == nil {
		t.Fatal("expected error dialing closed port")
	}
	if strings.Contains(err.Error(), "super-secret-cap-token") {
		t.Fatalf("capability leaked in error: %v", err)
	}
}

func TestValidTelegramFile(t *testing.T) {
	goodSecret := bytes.Repeat([]byte{0x01, 0xfe, 0x10, 0xab}, 8)
	if !validTelegramFile(goodSecret, true) {
		t.Fatal("expected valid 32-byte binary secret")
	}
	if validTelegramFile([]byte("plain text error page"), true) {
		t.Fatal("expected ASCII error page to be rejected as secret")
	}
	if validTelegramFile(bytes.Repeat([]byte{0x00}, 32), true) {
		t.Fatal("expected constant secret to be rejected")
	}

	goodConf := []byte("# comment\nproxy_for 1 149.154.175.50:443;\n")
	if !validTelegramFile(goodConf, false) {
		t.Fatal("expected valid proxy-multi.conf")
	}
	if validTelegramFile([]byte("proxy_for bad notanip;"), false) {
		t.Fatal("expected invalid proxy-multi.conf to be rejected")
	}
}

func TestRefreshFileRejectsOverflowAndBadStatus(t *testing.T) {
	dir := t.TempDir()
	dst := filepath.Join(dir, "proxy-multi.conf")

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/status":
			w.WriteHeader(http.StatusBadGateway)
		case "/big":
			_, _ = w.Write(bytes.Repeat([]byte("a"), (1<<20)+10))
		case "/ok":
			_, _ = w.Write([]byte("proxy_for 1 149.154.175.50:443;\n"))
		}
	}))
	defer srv.Close()

	if err := refreshFile(context.Background(), srv.URL+"/status", dst, false); err == nil {
		t.Fatal("expected error for non-200 status")
	}
	if err := refreshFile(context.Background(), srv.URL+"/big", dst, false); err == nil {
		t.Fatal("expected error for oversized body")
	}
	if err := refreshFile(context.Background(), srv.URL+"/ok", dst, false); err != nil {
		t.Fatalf("unexpected error for valid file: %v", err)
	}
	info, err := os.Stat(dst)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o640 {
		t.Fatalf("got mode %o, want 0640", info.Mode().Perm())
	}
}

func TestEnsureTokenKeyRejectsSymlink(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "real")
	if err := os.WriteFile(target, bytes.Repeat([]byte{1}, 32), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "token.key")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if err := ensureTokenKey(link); err == nil {
		t.Fatal("expected error for symlink token key")
	}
}

func TestEnsureTokenKeyConcurrent(t *testing.T) {
	path := filepath.Join(t.TempDir(), "token.key")
	const workers = 8
	errs := make(chan error, workers)
	var wg sync.WaitGroup
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs <- ensureTokenKey(path)
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("concurrent ensureTokenKey failed: %v", err)
		}
	}
	if err := validateTokenKey(path); err != nil {
		t.Fatalf("validateTokenKey: %v", err)
	}
}
