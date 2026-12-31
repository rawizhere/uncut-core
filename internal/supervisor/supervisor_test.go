package supervisor

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

func TestHelperProcess(t *testing.T) {
	if os.Getenv("GO_WANT_HELPER_PROCESS") != "1" {
		return
	}
	if pidFile := os.Getenv("HELPER_CHILD_PID_FILE"); pidFile != "" {
		child := exec.Command("sleep", "30")
		if err := child.Start(); err != nil {
			os.Exit(2)
		}
		_ = os.WriteFile(pidFile, []byte(strconv.Itoa(child.Process.Pid)), 0o600)
	}
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGTERM, syscall.SIGINT)
	fmt.Println("ready")
	select {
	case <-sig:
	case <-time.After(10 * time.Second):
	}
	if os.Getenv("HELPER_SLOW_EXIT") == "1" {
		time.Sleep(time.Second)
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
		if restartErr != nil && !strings.Contains(restartErr.Error(), "removed or supervisor stopped") {
			t.Fatalf("restart error = %v, want nil or a stopped supervisor", restartErr)
		}
	}
}

func TestFailedStartRetries(t *testing.T) {
	sup := New()
	defer sup.StopAll()
	spec := helperSpec(t, "late")
	target := spec.Command
	spec.Command = filepath.Join(t.TempDir(), "late")
	if _, err := sup.Reconcile(t.Context(), []ProcessSpec{spec}); err == nil {
		t.Fatal("missing executable started")
	}
	if up, ok := sup.GetStatus()["late"]; !ok || up {
		t.Fatalf("failed process must stay registered and down: ok=%t up=%t", ok, up)
	}
	if err := os.Symlink(target, spec.Command); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(10 * time.Second)
	for !sup.GetStatus()["late"] {
		if time.Now().After(deadline) {
			t.Fatal("failed start was never retried")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestConcurrentRestarts(t *testing.T) {
	sup := New()
	defer sup.StopAll()
	if _, err := sup.Reconcile(t.Context(), []ProcessSpec{helperSpec(t, "worker")}); err != nil {
		t.Fatal(err)
	}
	errs := make(chan error, 4)
	for range cap(errs) {
		go func() { errs <- sup.RestartProcess("worker") }()
	}
	for range cap(errs) {
		if err := <-errs; err != nil {
			t.Errorf("concurrent restart: %v", err)
		}
	}
	if got := sup.Generations()["worker"]; got != uint64(1+cap(errs)) {
		t.Fatalf("generation = %d, want %d", got, 1+cap(errs))
	}
}

func TestRestartHonoursContext(t *testing.T) {
	sup := New()
	defer sup.StopAll()
	spec := helperSpec(t, "stubborn")
	spec.Env = append(spec.Env, "HELPER_SLOW_EXIT=1")
	spec.LogPath = filepath.Join(t.TempDir(), "stubborn.log")
	if _, err := sup.Reconcile(t.Context(), []ProcessSpec{spec}); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		data, _ := os.ReadFile(spec.LogPath)
		if strings.Contains(string(data), "ready") {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("helper never became ready")
		}
		time.Sleep(10 * time.Millisecond)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	if err := sup.Restart(ctx, "stubborn"); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("restart error = %v, want deadline exceeded", err)
	}
}

func TestReconcile(t *testing.T) {
	sup := New()
	defer sup.StopAll()
	a, b := helperSpec(t, "a"), helperSpec(t, "b")
	step := func(want []string, specs []ProcessSpec, restart ...string) {
		t.Helper()
		moved, err := sup.Reconcile(t.Context(), specs, restart...)
		if err != nil || !slices.Equal(moved, want) {
			t.Fatalf("moved=%v err=%v, want %v", moved, err, want)
		}
	}
	step([]string{"a", "b"}, []ProcessSpec{a, b}, "a")
	if g := sup.Generations(); g["a"] != 1 || g["b"] != 1 {
		t.Fatalf("a fresh process was restarted: %v", g)
	}
	step(nil, []ProcessSpec{a, b})
	step([]string{"b"}, []ProcessSpec{a, b}, "b")
	a.Env = append(a.Env, "CHANGED=1")
	step([]string{"a"}, []ProcessSpec{a, b})
	step(nil, []ProcessSpec{a})
	if status := sup.GetStatus(); len(status) != 1 || !status["a"] {
		t.Fatalf("status = %v, want only a", status)
	}
}

func TestTerminateCleansProcessGroup(t *testing.T) {
	sup := New()
	defer sup.StopAll()

	pidFile := filepath.Join(t.TempDir(), "child.pid")
	spec := helperSpec(t, "pgroup")
	spec.Env = append(spec.Env, "HELPER_CHILD_PID_FILE="+pidFile)
	if _, err := sup.Reconcile(t.Context(), []ProcessSpec{spec}); err != nil {
		t.Fatalf("Reconcile: %v", err)
	}

	var childPID int
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if raw, err := os.ReadFile(pidFile); err == nil {
			if pid, err := strconv.Atoi(strings.TrimSpace(string(raw))); err == nil && pid > 0 {
				childPID = pid
				break
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	if childPID == 0 {
		t.Fatal("grandchild PID was not written")
	}

	if err := sup.Remove(t.Context(), "pgroup"); err != nil {
		t.Fatalf("Remove: %v", err)
	}

	// Grandchild must not survive process-group termination (wait briefly for init/subreaper reaping).
	dead := false
	reapDeadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(reapDeadline) {
		err := syscall.Kill(childPID, 0)
		if errors.Is(err, syscall.ESRCH) {
			dead = true
			break
		}
		// On Linux a zombie still responds to kill(pid, 0) until reaped; check /proc/<pid>/stat state.
		if stat, rerr := os.ReadFile(fmt.Sprintf("/proc/%d/stat", childPID)); rerr == nil && strings.Contains(string(stat), ") Z ") {
			dead = true
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !dead {
		_ = syscall.Kill(childPID, syscall.SIGKILL)
		t.Fatalf("grandchild pid %d survived supervisor Remove", childPID)
	}
}
