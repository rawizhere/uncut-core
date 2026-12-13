package supervisor

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sync"
	"syscall"
	"time"
)

type ProcessSpec struct {
	Name    string
	Command string
	Args    []string
	// Env appends KEY=VALUE pairs to os.Environ() for this child process.
	Env     []string
	Dir     string
	LogPath string
	// ProbeAddr: optional loopback TCP address for a local liveness probe; empty disables probing.
	ProbeAddr string
}

type ManagedProcess struct {
	Spec       ProcessSpec
	Cmd        *exec.Cmd
	Running    bool
	restarting bool
	done       chan struct{}
	Started    time.Time
	Backoff    time.Duration
	// ProbeFails: consecutive failed liveness probes; at 3 the process is killed so the monitor restarts it.
	ProbeFails int
}

type Supervisor struct {
	mu        sync.Mutex
	processes map[string]*ManagedProcess
	ctx       context.Context
	cancel    context.CancelFunc
}

func New() *Supervisor {
	ctx, cancel := context.WithCancel(context.Background())
	s := &Supervisor{
		processes: make(map[string]*ManagedProcess),
		ctx:       ctx,
		cancel:    cancel,
	}
	go s.watchProbes()
	return s
}

func (s *Supervisor) AddProcess(spec ProcessSpec) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.processes[spec.Name] = &ManagedProcess{
		Spec: spec,
	}
}

func (s *Supervisor) StartAll() {
	s.mu.Lock()
	defer s.mu.Unlock()

	for name, mp := range s.processes {
		if mp.Running {
			continue
		}
		s.startProcess(name, mp)
	}
}

func (s *Supervisor) startProcess(name string, mp *ManagedProcess) {
	// One live process per ManagedProcess: a blind start here spawns a duplicate that dies on a busy bind and restarts forever.
	if mp.Running || s.ctx.Err() != nil {
		return
	}
	cmd := exec.CommandContext(s.ctx, mp.Spec.Command, mp.Spec.Args...)
	// Stop is SIGTERM, not CommandContext's default SIGKILL; the grace stays under docker's own 10s kill.
	cmd.Cancel = func() error { return cmd.Process.Signal(syscall.SIGTERM) }
	cmd.WaitDelay = 5 * time.Second
	if mp.Spec.Dir != "" {
		cmd.Dir = mp.Spec.Dir
	}
	if len(mp.Spec.Env) > 0 {
		cmd.Env = append(os.Environ(), mp.Spec.Env...)
	}

	stdoutW := io.Writer(os.Stdout)
	stderrW := io.Writer(os.Stderr)

	// Opened per start, closed by the monitor after Wait: a crash loop would otherwise leak one fd per restart.
	var logFile *os.File
	if mp.Spec.LogPath != "" {
		_ = os.MkdirAll(filepath.Dir(mp.Spec.LogPath), 0o755)
		if f, err := os.OpenFile(mp.Spec.LogPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o640); err == nil {
			logFile = f
			stdoutW = io.MultiWriter(os.Stdout, f)
			stderrW = io.MultiWriter(os.Stderr, f)
		}
	}

	cmd.Stdout = stdoutW
	cmd.Stderr = stderrW

	if err := cmd.Start(); err != nil {
		if logFile != nil {
			_ = logFile.Close()
		}
		slog.Error("Failed to start process", "process", name, "error", err)
		return
	}

	done := make(chan struct{})
	mp.Cmd = cmd
	mp.Running = true
	mp.done = done
	mp.ProbeFails = 0
	mp.Started = time.Now()
	slog.Info("Started managed process", "process", name, "pid", cmd.Process.Pid)

	// The monitor waits on ITS OWN cmd exactly once, then hands the restart to startProcess: looping Wait on the reaped cmd cascades duplicate starts.
	cmdLocal := cmd
	go func(n string, proc *ManagedProcess) {
		_ = cmdLocal.Wait()
		if logFile != nil {
			_ = logFile.Close()
		}
		s.mu.Lock()
		proc.Running = false
		close(done)
		restarting := proc.restarting
		stopped := s.ctx.Err() != nil || restarting
		if time.Since(proc.Started) > 30*time.Second {
			proc.Backoff = 0
		}
		// Starts at 1s: a zero backoff doubles to zero and a crash loop spins hot.
		proc.Backoff = min(max(proc.Backoff*2, time.Second), 30*time.Second)
		backoff := proc.Backoff
		s.mu.Unlock()

		if stopped {
			if !restarting {
				slog.Info("Managed process stopped", "process", n)
			}
			return
		}

		slog.Warn("Managed process crashed, restarting...", "process", n, "backoff", backoff)
		select {
		case <-s.ctx.Done():
			return
		case <-time.After(backoff):
		}

		s.mu.Lock()
		defer s.mu.Unlock()
		if s.ctx.Err() != nil || s.processes[n] != proc || proc.restarting {
			return
		}
		s.startProcess(n, proc)
	}(name, mp)
}

// Respec replaces a registered process's spec for its next start and reports whether it changed; the caller restarts it.
func (s *Supervisor) Respec(spec ProcessSpec) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	mp, ok := s.processes[spec.Name]
	if !ok {
		return false
	}
	cur := mp.Spec
	if cur.Command == spec.Command && slices.Equal(cur.Args, spec.Args) && slices.Equal(cur.Env, spec.Env) &&
		cur.Dir == spec.Dir && cur.LogPath == spec.LogPath && cur.ProbeAddr == spec.ProbeAddr {
		return false
	}
	mp.Spec = spec
	return true
}

// EnsureProcess registers and starts spec if absent; if already present, it updates the spec and reports whether a restart is needed.
func (s *Supervisor) EnsureProcess(spec ProcessSpec) bool {
	s.mu.Lock()
	if _, ok := s.processes[spec.Name]; !ok {
		mp := &ManagedProcess{
			Spec:    spec,
			Backoff: time.Second,
		}
		s.processes[spec.Name] = mp
		s.startProcess(spec.Name, mp)
		s.mu.Unlock()
		return false
	}
	s.mu.Unlock()
	return s.Respec(spec)
}

// RemoveProcess stops a registered process (if running) and removes it from supervision so /healthz and crash-restarts no longer track it.
func (s *Supervisor) RemoveProcess(name string) {
	s.mu.Lock()
	mp, ok := s.processes[name]
	if !ok {
		s.mu.Unlock()
		return
	}
	mp.restarting = true
	done := mp.done
	var proc *os.Process
	if mp.Running && mp.Cmd != nil && mp.Cmd.Process != nil {
		proc = mp.Cmd.Process
		slog.Info("Stopping removed process", "process", name, "pid", proc.Pid)
		_ = proc.Signal(syscall.SIGTERM)
	}
	delete(s.processes, name)
	s.mu.Unlock()

	if proc != nil && done != nil {
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			_ = proc.Kill()
			select {
			case <-done:
			case <-time.After(2 * time.Second):
			}
		}
	}
}

func (s *Supervisor) ReloadSingBox() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	mp, ok := s.processes["sing-box"]

	if !ok || !mp.Running || mp.Cmd == nil || mp.Cmd.Process == nil {
		return fmt.Errorf("sing-box is not running")
	}

	slog.Info("Reloading sing-box configuration via SIGHUP", "pid", mp.Cmd.Process.Pid)
	return mp.Cmd.Process.Signal(syscall.SIGHUP)
}

func (s *Supervisor) RestartProcess(name string) error {
	s.mu.Lock()
	mp, ok := s.processes[name]
	if !ok {
		s.mu.Unlock()
		return fmt.Errorf("process %s not registered", name)
	}

	mp.restarting = true
	done := mp.done
	var proc *os.Process
	if mp.Running && mp.Cmd != nil && mp.Cmd.Process != nil {
		proc = mp.Cmd.Process
		slog.Info("Restarting process", "process", name, "pid", proc.Pid)
		_ = proc.Signal(syscall.SIGTERM)
	}
	s.mu.Unlock()

	// Wait on the monitor's done channel rather than polling mp.Running (polling raced an immediate crash-restart); SIGKILL if graceful stop hangs.
	if proc != nil && done != nil {
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			_ = proc.Kill()
			select {
			case <-done:
			case <-time.After(2 * time.Second):
			}
		}
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	mp.restarting = false
	if s.ctx.Err() != nil || s.processes[name] != mp {
		return fmt.Errorf("process %s removed or supervisor stopped", name)
	}
	if mp.Running {
		return fmt.Errorf("process %s did not exit", name)
	}
	s.startProcess(name, mp)
	if !mp.Running {
		return fmt.Errorf("failed to start %s", name)
	}
	return nil
}

func (s *Supervisor) ReloadNginx() error {
	slog.Info("Reloading nginx configuration")
	cmd := exec.Command("nginx", "-s", "reload")
	return cmd.Run()
}

// watchProbes kills processes that stopped serving: restart-on-exit cannot see a hung process, a TLS handshake can.
func (s *Supervisor) watchProbes() {
	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-s.ctx.Done():
			return
		case <-ticker.C:
		}

		type target struct {
			name string
			mp   *ManagedProcess
			addr string
			cmd  *exec.Cmd
		}
		s.mu.Lock()
		var targets []target
		for name, mp := range s.processes {
			if mp.Spec.ProbeAddr != "" && mp.Running && mp.Cmd != nil && mp.Cmd.Process != nil {
				targets = append(targets, target{name, mp, mp.Spec.ProbeAddr, mp.Cmd})
			}
		}
		s.mu.Unlock()

		for _, t := range targets {
			ok := probeTCP(t.addr)
			s.mu.Lock()
			if t.mp.Cmd != t.cmd || t.mp.Spec.ProbeAddr != t.addr || s.processes[t.name] != t.mp {
				s.mu.Unlock()
				continue
			}
			if ok {
				t.mp.ProbeFails = 0
			} else if t.mp.Running && t.mp.ProbeFails < 3 {
				t.mp.ProbeFails++
				if t.mp.ProbeFails == 3 {
					slog.Warn("Liveness probe failed repeatedly, killing process", "process", t.name, "addr", t.mp.Spec.ProbeAddr)
					_ = t.mp.Cmd.Process.Kill()
				}
			}
			s.mu.Unlock()
		}
	}
}

// probeTCP verifies the loopback listener accepts connections without triggering outbound Reality fallback handshakes.
func probeTCP(addr string) bool {
	d := net.Dialer{Timeout: 3 * time.Second}
	conn, err := d.Dial("tcp", addr)
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}

func (s *Supervisor) GetStatus() map[string]bool {
	s.mu.Lock()
	defer s.mu.Unlock()

	status := make(map[string]bool)
	for name, mp := range s.processes {
		status[name] = mp.Running && mp.ProbeFails < 3
	}
	return status
}

// StopAll cancels the context, which SIGTERMs every child through its Cancel, and waits for them to exit.
func (s *Supervisor) StopAll() {
	s.cancel()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		s.mu.Lock()
		running := false
		for _, mp := range s.processes {
			running = running || mp.Running
		}
		s.mu.Unlock()
		if !running {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
}
