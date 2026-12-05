// Package xrayconf — process management.
//
// ProcessManager owns one managed `xray run` process for the live config
// in a Manager's ConfigDir. Xray-core has no SIGHUP config reload, so a
// "reload" is a graceful restart: SIGTERM, wait, then start again against
// the (possibly rolled-back) config file. The PID file and log live next
// to the config so a stale process from an earlier run can be found.
package xrayconf

import (
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// ProcessManager manages a single `xray run -config <config.json>`
// process. It is not safe for concurrent use.
type ProcessManager struct {
	XrayBin   string
	ConfigDir string
	// StopTimeout bounds the graceful SIGTERM wait before SIGKILL.
	StopTimeout time.Duration
	// StartGrace is how long Start waits to make sure the new process
	// stays up (a bad config makes xray exit almost immediately).
	StartGrace time.Duration
}

func NewProcessManager(xrayBin, configDir string) *ProcessManager {
	return &ProcessManager{
		XrayBin:     xrayBin,
		ConfigDir:   configDir,
		StopTimeout: 5 * time.Second,
		StartGrace:  800 * time.Millisecond,
	}
}

func (pm *ProcessManager) pidFile() string { return filepath.Join(pm.ConfigDir, "xray.pid") }
func (pm *ProcessManager) logFile() string { return filepath.Join(pm.ConfigDir, "xray.log") }
func (pm *ProcessManager) configPath() string {
	return filepath.Join(pm.ConfigDir, "config.json")
}

func (pm *ProcessManager) readPID() (int, error) {
	raw, err := os.ReadFile(pm.pidFile())
	if err != nil {
		return 0, err
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(raw)))
	if err != nil || pid <= 0 {
		return 0, fmt.Errorf("xrayconf: corrupt pid file")
	}
	return pid, nil
}

// IsRunning reports whether the PID in the pid file is a live process.
func (pm *ProcessManager) IsRunning() bool {
	pid, err := pm.readPID()
	if err != nil {
		return false
	}
	proc, err := os.FindProcess(pid)
	if err != nil {
		return false
	}
	// Signal 0 only checks existence; a zombie still answers, so also
	// require the pid file to be ours (it is written only by Start).
	return proc.Signal(syscall.Signal(0)) == nil
}

// Start launches `xray run` against the live config, unless it is
// already running. It returns an error if the process exits inside
// StartGrace (typical for a config the runtime rejects, e.g. a port
// already bound) instead of leaving a dead pid file behind.
func (pm *ProcessManager) Start() error {
	if pm.IsRunning() {
		return nil
	}
	if err := os.MkdirAll(pm.ConfigDir, 0o700); err != nil {
		return err
	}
	if _, err := os.Stat(pm.configPath()); err != nil {
		return fmt.Errorf("xrayconf: no live config at %s: %w", pm.configPath(), err)
	}
	logF, err := os.OpenFile(pm.logFile(), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer logF.Close()
	cmd := exec.Command(pm.XrayBin, "run", "-config", pm.configPath())
	cmd.Stdout = logF
	cmd.Stderr = logF
	// Detach: the agent must be able to exit while xray keeps running.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("xrayconf: start xray: %w", err)
	}
	pid := cmd.Process.Pid
	if err := os.WriteFile(pm.pidFile(), []byte(strconv.Itoa(pid)), 0o600); err != nil {
		_ = cmd.Process.Kill()
		return err
	}
	// Watch for an early exit in the background; Start polls it below.
	exited := make(chan error, 1)
	go func() { exited <- cmd.Wait() }()
	select {
	case err := <-exited:
		_ = os.Remove(pm.pidFile())
		return fmt.Errorf("xrayconf: xray exited during startup: %v (see %s)", err, pm.logFile())
	case <-time.After(pm.StartGrace):
		// Still up after the grace period — hand the process off. The
		// goroutine keeps reaping it so it never becomes a zombie.
		go func() { <-exited }()
		return nil
	}
}

// Stop terminates the managed process gracefully (SIGTERM, then SIGKILL
// after StopTimeout). It is a no-op when nothing is running.
func (pm *ProcessManager) Stop() error {
	pid, err := pm.readPID()
	if err != nil {
		return nil // no pid file — nothing to stop.
	}
	proc, err := os.FindProcess(pid)
	if err != nil {
		_ = os.Remove(pm.pidFile())
		return nil
	}
	_ = proc.Signal(syscall.SIGTERM)
	deadline := time.Now().Add(pm.StopTimeout)
	for time.Now().Before(deadline) {
		if proc.Signal(syscall.Signal(0)) != nil {
			_ = os.Remove(pm.pidFile())
			return nil
		}
		time.Sleep(100 * time.Millisecond)
	}
	_ = proc.Kill()
	_ = os.Remove(pm.pidFile())
	return nil
}

// Restart is Stop + Start. A failed Start leaves the process stopped;
// the caller (Manager.Apply / the agent) rolls the config back and
// retries against the previous config.
func (pm *ProcessManager) Restart() error {
	if err := pm.Stop(); err != nil {
		return err
	}
	return pm.Start()
}

// Probe dials each inbound port on localhost until all answer or the
// timeout expires. It also requires the managed process to be alive.
func (pm *ProcessManager) Probe(ports []int, timeout time.Duration) error {
	if !pm.IsRunning() {
		return fmt.Errorf("xrayconf: probe failed: xray process is not running")
	}
	deadline := time.Now().Add(timeout)
	for _, port := range ports {
		ok := false
		for time.Now().Before(deadline) {
			conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 500*time.Millisecond)
			if err == nil {
				conn.Close()
				ok = true
				break
			}
			if !pm.IsRunning() {
				return fmt.Errorf("xrayconf: probe failed: xray process died while probing port %d", port)
			}
			time.Sleep(200 * time.Millisecond)
		}
		if !ok {
			return fmt.Errorf("xrayconf: probe failed: port %d did not accept a connection within %s", port, timeout)
		}
	}
	return nil
}
