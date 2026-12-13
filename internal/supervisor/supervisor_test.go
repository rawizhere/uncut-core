package supervisor

import (
	"os"
	"os/signal"
	"path/filepath"
	"sync"
	"syscall"
	"testing"
	"time"
)

func TestHelperProcess(t *testing.T) {
	if os.Getenv("GO_WANT_HELPER_PROCESS") != "1" {
		return
	}
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGTERM, syscall.SIGINT)
	select {
	case <-sig:
	case <-time.After(10 * time.Second):
	}
	os.Exit(0)
}

func helperSpec(t *testing.T, name string) ProcessSpec {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	return ProcessSpec{
		Name:    name,
		Command: exe,
		Args:    []string{"-test.run=TestHelperProcess"},
		Env:     []string{"GO_WANT_HELPER_PROCESS=1"},
	}
}

func TestRestartMissingExecutable(t *testing.T) {
	sup := New()
	defer sup.StopAll()
	sup.AddProcess(ProcessSpec{Name: "test", Command: filepath.Join(t.TempDir(), "missing")})
	if err := sup.RestartProcess("test"); err == nil {
		t.Fatal("restart reported success")
	}
}

func TestRestartVsRemoveRace(t *testing.T) {
	for range 5 {
		sup := New()
		sup.AddProcess(helperSpec(t, "worker"))
		sup.StartAll()

		var wg sync.WaitGroup
		wg.Add(3)
		go func() {
			defer wg.Done()
			_ = sup.RestartProcess("worker")
		}()
		go func() {
			defer wg.Done()
			time.Sleep(5 * time.Millisecond)
			sup.RemoveProcess("worker")
		}()
		go func() {
			defer wg.Done()
			for range 10 {
				_ = sup.GetStatus()
				sup.Respec(helperSpec(t, "worker"))
				time.Sleep(time.Millisecond)
			}
		}()
		wg.Wait()

		if _, exists := sup.GetStatus()["worker"]; exists {
			sup.StopAll()
			t.Fatal("removed process re-registered by concurrent RestartProcess")
		}
		sup.StopAll()
	}
}

func TestRestartVsStopAllRace(t *testing.T) {
	for range 5 {
		sup := New()
		sup.AddProcess(helperSpec(t, "worker"))
		sup.StartAll()

		var wg sync.WaitGroup
		var restartErr error
		wg.Add(2)
		go func() {
			defer wg.Done()
			restartErr = sup.RestartProcess("worker")
		}()
		go func() {
			defer wg.Done()
			time.Sleep(5 * time.Millisecond)
			sup.StopAll()
		}()
		wg.Wait()

		if sup.GetStatus()["worker"] {
			t.Fatal("process still running after StopAll")
		}
		_ = restartErr
	}
}
