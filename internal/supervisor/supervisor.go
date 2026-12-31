package supervisor

import (
	"context"
	"errors"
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

const (
	restartGrace   = 10 * time.Second
	shutdownGrace  = 5 * time.Second
	restartTimeout = 20 * time.Second
	maxBackoff     = 30 * time.Second
	stableUptime   = 30 * time.Second
	maxProbeFails  = 3
)

// process is one supervised child; its run goroutine is the only code that starts, waits on or stops it.
type process struct {
	spec       ProcessSpec
	launched   bool
	running    bool
	generation uint64
	probeFails int
	proc       *os.Process
	started    time.Time
	stop       context.CancelFunc
	stopping   <-chan struct{}
	restarts   chan chan error
	finished   chan struct{}
}

type Supervisor struct {
	mu        sync.Mutex
	processes map[string]*process
	ctx       context.Context
	cancel    context.CancelFunc
}

func New() *Supervisor {
	ctx, cancel := context.WithCancel(context.Background())
	s := &Supervisor{
		processes: make(map[string]*process),
		ctx:       ctx,
		cancel:    cancel,
	}
	go s.watchProbes()
	return s
}

// AddProcess registers spec without starting it; an already registered name keeps its process.
func (s *Supervisor) AddProcess(spec ProcessSpec) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.processes[spec.Name]; !ok {
		s.processes[spec.Name] = s.newProcess(spec)
	}
}

func (s *Supervisor) newProcess(spec ProcessSpec) *process {
	ctx, cancel := context.WithCancel(s.ctx)
	return &process{
		spec:     spec,
		stop:     cancel,
		stopping: ctx.Done(),
		restarts: make(chan chan error),
		finished: make(chan struct{}),
	}
}

// StartAll starts every registered process that was not started yet; failed starts retry in the background.
func (s *Supervisor) StartAll() {
	s.mu.Lock()
	var names []string
	for name, p := range s.processes {
		if !p.launched {
			names = append(names, name)
		}
	}
	s.mu.Unlock()
	for _, name := range names {
		_ = s.launch(name)
	}
}

// launch starts the lifecycle goroutine of a registered process and returns the result of its first start.
func (s *Supervisor) launch(name string) error {
	s.mu.Lock()
	p, ok := s.processes[name]
	if !ok || p.launched || s.ctx.Err() != nil {
		s.mu.Unlock()
		return nil
	}
	p.launched = true
	s.mu.Unlock()
	first := make(chan error, 1)
	go s.run(name, p, first)
	return <-first
}

// run owns one process: start, wait for exit, back off, start again. A failed start takes the same retry path as a crash.
func (s *Supervisor) run(name string, p *process, reply chan error) {
	defer close(p.finished)
	var backoff time.Duration
	for {
		exit, err := s.start(p)
		if reply != nil {
			reply <- err
			reply = nil
		}
		if err != nil {
			slog.Error("Failed to start process", "process", name, "error", err)
		} else {
			select {
			case <-exit:
			case reply = <-p.restarts:
				slog.Info("Restarting process", "process", name)
				s.terminate(p, exit)
				backoff = 0
				continue
			case <-p.stopping:
				s.terminate(p, exit)
				slog.Info("Managed process stopped", "process", name)
				return
			}
			if time.Since(p.started) > stableUptime {
				backoff = 0
			}
		}

		backoff = min(max(backoff*2, time.Second), maxBackoff)
		slog.Warn("Managed process is down, starting again", "process", name, "backoff", backoff)
		select {
		case <-time.After(backoff):
		case reply = <-p.restarts:
			backoff = 0
		case <-p.stopping:
			return
		}
	}
}

// start spawns the current spec; the returned channel closes once the child is reaped and marked down.
func (s *Supervisor) start(p *process) (<-chan struct{}, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	select {
	case <-p.stopping:
		return nil, errors.New("process removed or supervisor stopped")
	default:
	}
	spec := p.spec
	cmd := exec.Command(spec.Command, spec.Args...)
	// Isolate each managed service in its own process group so force-killing a master (e.g. nginx) also cleans up workers.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	// Bounds Wait when a grandchild keeps the output pipes open after the child exits.
	cmd.WaitDelay = 2 * time.Second
	cmd.Dir = spec.Dir
	if len(spec.Env) > 0 {
		cmd.Env = append(os.Environ(), spec.Env...)
	}

	cmd.Stdout = io.Writer(os.Stdout)
	cmd.Stderr = io.Writer(os.Stderr)

	// Opened per start and closed after Wait: a crash loop would otherwise leak one fd per restart.
	var logFile *os.File
	if spec.LogPath != "" {
		_ = os.MkdirAll(filepath.Dir(spec.LogPath), 0o755)
		if f, err := os.OpenFile(spec.LogPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o640); err == nil {
			logFile = f
			cmd.Stdout = io.MultiWriter(os.Stdout, f)
			cmd.Stderr = io.MultiWriter(os.Stderr, f)
		}
	}

	if err := cmd.Start(); err != nil {
		if logFile != nil {
			_ = logFile.Close()
		}
		return nil, fmt.Errorf("start %s: %w", spec.Name, err)
	}

	p.proc = cmd.Process
	p.running = true
	p.generation++
	p.probeFails = 0
	p.started = time.Now()
	slog.Info("Started managed process", "process", spec.Name, "pid", cmd.Process.Pid)

	exit := make(chan struct{})
	go func() {
		_ = cmd.Wait()
		if logFile != nil {
			_ = logFile.Close()
		}
		s.mu.Lock()
		p.running = false
		s.mu.Unlock()
		close(exit)
	}()
	return exit, nil
}

func signalGroup(proc *os.Process, sig syscall.Signal) {
	if proc == nil {
		return
	}
	if err := syscall.Kill(-proc.Pid, sig); err != nil {
		_ = proc.Signal(sig)
	}
}

// terminate sends SIGTERM, then SIGKILL after the grace; daemon shutdown shortens the grace to stay under docker's 10s kill.
func (s *Supervisor) terminate(p *process, exit <-chan struct{}) {
	signalGroup(p.proc, syscall.SIGTERM)
	select {
	case <-exit:
		return
	case <-time.After(restartGrace):
	case <-s.ctx.Done():
		select {
		case <-exit:
			return
		case <-time.After(shutdownGrace):
		}
	}
	signalGroup(p.proc, syscall.SIGKILL)
	<-exit
}

func sameSpec(a, b ProcessSpec) bool {
	return a.Command == b.Command && slices.Equal(a.Args, b.Args) && slices.Equal(a.Env, b.Env) &&
		a.Dir == b.Dir && a.LogPath == b.LogPath && a.ProbeAddr == b.ProbeAddr
}

// Respec replaces a registered process's spec for its next start and reports whether it changed; the caller restarts it.
func (s *Supervisor) Respec(spec ProcessSpec) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, ok := s.processes[spec.Name]
	if !ok || sameSpec(p.spec, spec) {
		return false
	}
	p.spec = spec
	return true
}

// EnsureProcess starts spec if absent; if already present, it updates the spec and reports whether a restart is needed.
func (s *Supervisor) EnsureProcess(spec ProcessSpec) bool {
	s.mu.Lock()
	_, ok := s.processes[spec.Name]
	s.mu.Unlock()
	if ok {
		return s.Respec(spec)
	}
	s.AddProcess(spec)
	_ = s.launch(spec.Name)
	return false
}

// Reconcile makes specs the exact set of managed processes and returns the names it started or restarted.
func (s *Supervisor) Reconcile(ctx context.Context, specs []ProcessSpec, restart ...string) ([]string, error) {
	want := make(map[string]bool, len(specs))
	for _, spec := range specs {
		want[spec.Name] = true
	}
	s.mu.Lock()
	var gone []string
	known := make(map[string]bool, len(s.processes))
	for name, p := range s.processes {
		known[name] = p.launched
		if !want[name] {
			gone = append(gone, name)
		}
	}
	s.mu.Unlock()

	var errs []error
	for _, name := range gone {
		errs = append(errs, s.Remove(ctx, name))
	}
	var moved []string
	for _, spec := range specs {
		changed := s.Respec(spec)
		var err error
		switch {
		case !known[spec.Name]:
			s.AddProcess(spec)
			err = s.launch(spec.Name)
		case changed || slices.Contains(restart, spec.Name):
			err = s.Restart(ctx, spec.Name)
		default:
			continue
		}
		moved = append(moved, spec.Name)
		errs = append(errs, err)
	}
	return moved, errors.Join(errs...)
}

// RemoveProcess is Remove with the default stop timeout.
func (s *Supervisor) RemoveProcess(name string) {
	ctx, cancel := context.WithTimeout(context.Background(), restartTimeout)
	defer cancel()
	if err := s.Remove(ctx, name); err != nil {
		slog.Warn("Removed process is still stopping", "process", name, "error", err)
	}
}

// Remove drops a process from supervision and waits for its exit until ctx ends.
func (s *Supervisor) Remove(ctx context.Context, name string) error {
	s.mu.Lock()
	p, ok := s.processes[name]
	if ok {
		delete(s.processes, name)
		p.stop()
	}
	launched := ok && p.launched
	s.mu.Unlock()
	if !launched {
		return nil
	}
	select {
	case <-p.finished:
		return nil
	case <-ctx.Done():
		return fmt.Errorf("stop %s: %w", name, ctx.Err())
	}
}

// SignalProcess sends sig to a running managed process by name.
func (s *Supervisor) SignalProcess(name string, sig os.Signal) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, ok := s.processes[name]
	if !ok || !p.running {
		return fmt.Errorf("%s is not running", name)
	}
	slog.Info("Signaling managed process", "process", name, "signal", sig.String(), "pid", p.proc.Pid)
	return p.proc.Signal(sig)
}

// RestartProcess is Restart with the default timeout.
func (s *Supervisor) RestartProcess(name string) error {
	ctx, cancel := context.WithTimeout(context.Background(), restartTimeout)
	defer cancel()
	return s.Restart(ctx, name)
}

// Restart stops and starts one process and returns the start result; concurrent calls queue on the process and each gets its own restart.
func (s *Supervisor) Restart(ctx context.Context, name string) error {
	s.mu.Lock()
	p, ok := s.processes[name]
	launched := ok && p.launched
	s.mu.Unlock()
	if !ok {
		return fmt.Errorf("process %s not registered", name)
	}
	if !launched {
		return s.launch(name)
	}
	reply := make(chan error, 1)
	select {
	case p.restarts <- reply:
	case <-p.finished:
		return fmt.Errorf("process %s removed or supervisor stopped", name)
	case <-ctx.Done():
		return fmt.Errorf("restart %s: %w", name, ctx.Err())
	}
	select {
	case err := <-reply:
		return err
	case <-ctx.Done():
		return fmt.Errorf("restart %s: %w", name, ctx.Err())
	}
}

// watchProbes kills processes that stopped accepting TCP connections: restart-on-exit cannot see a hung process.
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
			name       string
			p          *process
			addr       string
			generation uint64
		}
		s.mu.Lock()
		var targets []target
		for name, p := range s.processes {
			if p.spec.ProbeAddr != "" && p.running {
				targets = append(targets, target{name, p, p.spec.ProbeAddr, p.generation})
			}
		}
		s.mu.Unlock()

		for _, t := range targets {
			ok := probeTCP(t.addr)
			s.mu.Lock()
			switch {
			case !t.p.running || t.p.generation != t.generation || s.processes[t.name] != t.p:
			case ok:
				t.p.probeFails = 0
			case t.p.probeFails < maxProbeFails:
				t.p.probeFails++
				if t.p.probeFails == maxProbeFails {
					slog.Warn("Liveness probe failed repeatedly, killing process", "process", t.name, "addr", t.addr)
					signalGroup(t.p.proc, syscall.SIGKILL)
				}
			}
			s.mu.Unlock()
		}
	}
}

// probeTCP only checks that the loopback listener accepts a TCP connection; it sends no bytes and starts no TLS handshake.
func probeTCP(addr string) bool {
	d := net.Dialer{Timeout: 3 * time.Second}
	conn, err := d.Dial("tcp", addr)
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}

func (p *process) healthy() bool { return p.running && p.probeFails < maxProbeFails }

func (s *Supervisor) GetStatus() map[string]bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	status := make(map[string]bool, len(s.processes))
	for name, p := range s.processes {
		status[name] = p.healthy()
	}
	return status
}

// Generations maps each process to its start count, or 0 while it is down; a changed value means it restarted.
func (s *Supervisor) Generations() map[string]uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make(map[string]uint64, len(s.processes))
	for name, p := range s.processes {
		out[name] = 0
		if p.healthy() {
			out[name] = p.generation
		}
	}
	return out
}

// StopAll stops every child and waits up to 10s for them to exit; the supervisor cannot be reused.
func (s *Supervisor) StopAll() {
	s.mu.Lock()
	s.cancel()
	var launched []*process
	for _, p := range s.processes {
		if p.launched {
			launched = append(launched, p)
		}
	}
	s.mu.Unlock()
	deadline := time.After(10 * time.Second)
	for _, p := range launched {
		select {
		case <-p.finished:
		case <-deadline:
			slog.Warn("Some processes did not exit in time")
			return
		}
	}
}
