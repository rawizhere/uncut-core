package system

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

func TestCalcMemUsedKBClamp(t *testing.T) {
	if got := calcMemUsedKB(1000, 200, 400, 100, 100); got != 600 {
		t.Fatalf("got %d, want 600", got)
	}
	if got := calcMemUsedKB(1000, 200, 1200, 100, 100); got != 0 {
		t.Fatalf("available > total should clamp to 0, got %d", got)
	}
	if got := calcMemUsedKB(1000, 500, 0, 400, 300); got != 0 {
		t.Fatalf("fallback underflow should clamp to 0, got %d", got)
	}
}

func TestRunSpeedtest(t *testing.T) {
	var pingCount atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/__down":
			if r.URL.Query().Get("bytes") == "0" {
				if pingCount.Add(1) == 1 {
					http.Error(w, "flaky", http.StatusServiceUnavailable)
					return
				}
				w.WriteHeader(http.StatusOK)
				return
			}
			_, _ = w.Write(make([]byte, 16*1024))
		case "/__up":
			if r.ContentLength != 8*1024 {
				http.Error(w, "missing content-length", http.StatusBadRequest)
				return
			}
			_, _ = io.Copy(io.Discard, r.Body)
			w.WriteHeader(http.StatusOK)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	res, err := runSpeedtest(context.Background(), srv.Client(), srv.URL, 16*1024, 8*1024)
	if err != nil {
		t.Fatalf("runSpeedtest: %v", err)
	}
	if res.DownloadMbps <= 0 || res.UploadMbps <= 0 {
		t.Fatalf("expected positive throughput, got %+v", res)
	}

	failSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "denied", http.StatusForbidden)
	}))
	defer failSrv.Close()
	if _, err := runSpeedtest(context.Background(), failSrv.Client(), failSrv.URL, 1024, 1024); err == nil {
		t.Fatal("expected error on HTTP 403 download")
	}
}
