package main

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/chenxinxin7373-oss/qiming-panel/internal/agentproto"
)

func sha256Of(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// fakeMaster serves one download: the bytes for (version, platform).
// It asserts the Agent authenticates with its token.
func fakeMaster(t *testing.T, token string, files map[string][]byte) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+token {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		if r.URL.Path != "/api/v1/agent/download" {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		key := r.URL.Query().Get("version") + "/" + r.URL.Query().Get("os") + "/" + r.URL.Query().Get("arch")
		b, ok := files[key]
		if !ok {
			http.Error(w, "release not found", http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		_, _ = w.Write(b)
	}))
}

// upgradeScript is a fake "new binary": a shell script that reports
// the given version on -version and exits 1 otherwise. It is test
// data, never a real binary — the Agent only runs it for the
// pre-flight check.
func upgradeScript(t *testing.T, ver string) []byte {
	t.Helper()
	return []byte("#!/bin/sh\nif [ \"$1\" = \"-version\" ]; then echo \"qiming-agent " + ver + "\"; exit 0; fi\nexit 1\n")
}

func TestUpgradeChecksumMismatch(t *testing.T) {
	dir := t.TempDir()
	ts := fakeMaster(t, "tok", map[string][]byte{
		"v9.9.9/linux/amd64": []byte("new-binary-bytes"),
	})
	defer ts.Close()
	a := newRemoteAgent(remoteConfig{MasterURL: ts.URL, Token: "tok", ConfigDir: dir})
	var execCalled bool
	oldExec := execSelf
	execSelf = func(string, []string, []string) error { execCalled = true; return nil }
	defer func() { execSelf = oldExec }()

	reports := make(chan agentproto.UpgradeResult, 4)
	a.handleUpgrade(agentproto.Command{
		ID: "up-1", Kind: "upgrade",
		Upgrade: &agentproto.UpgradeSpec{Version: "v9.9.9", SHA256: sha256Of([]byte("different-bytes"))},
	}, func(res agentproto.UpgradeResult) { reports <- res })

	timeout := time.After(10 * time.Second)
	var got []agentproto.UpgradeResult
	for len(got) < 2 {
		select {
		case r := <-reports:
			got = append(got, r)
		case <-timeout:
			t.Fatalf("only %d reports, want started + failed", len(got))
		}
	}
	if got[0].Status != "started" || got[1].Status != "failed" || !strings.Contains(got[1].Error, "checksum mismatch") {
		t.Fatalf("reports = %+v, want started then failed/checksum mismatch", got)
	}
	if execCalled {
		t.Fatal("checksum mismatch still exec'd a binary")
	}
}

func TestUpgradePreflightFailure(t *testing.T) {
	dir := t.TempDir()
	bad := []byte("#!/bin/sh\nexit 1\n")
	ts := fakeMaster(t, "tok", map[string][]byte{"v9.9.9/linux/amd64": bad})
	defer ts.Close()
	a := newRemoteAgent(remoteConfig{MasterURL: ts.URL, Token: "tok", ConfigDir: dir})

	reports := make(chan agentproto.UpgradeResult, 4)
	a.handleUpgrade(agentproto.Command{
		ID: "up-1", Kind: "upgrade",
		Upgrade: &agentproto.UpgradeSpec{Version: "v9.9.9", SHA256: sha256Of(bad)},
	}, func(res agentproto.UpgradeResult) { reports <- res })

	timeout := time.After(10 * time.Second)
	var got []agentproto.UpgradeResult
	for len(got) < 2 {
		select {
		case r := <-reports:
			got = append(got, r)
		case <-timeout:
			t.Fatalf("only %d reports, want started + failed", len(got))
		}
	}
	if got[1].Status != "failed" || !strings.Contains(got[1].Error, "pre-flight") {
		t.Fatalf("reports = %+v, want failed/pre-flight", got)
	}
}

func TestUpgradeToSwapAndExecFailureRestore(t *testing.T) {
	dir := t.TempDir()
	exePath := filepath.Join(dir, "qiming-agent")
	if err := os.WriteFile(exePath, []byte("old-binary"), 0o755); err != nil {
		t.Fatalf("write old binary: %v", err)
	}
	script := upgradeScript(t, "v9.9.9-test")
	ts := fakeMaster(t, "tok", map[string][]byte{"v9.9.9-test/linux/amd64": script})
	defer ts.Close()
	a := newRemoteAgent(remoteConfig{MasterURL: ts.URL, Token: "tok", ConfigDir: dir})

	oldExecutable := osExecutable
	osExecutable = func() (string, error) { return exePath, nil }
	defer func() { osExecutable = oldExecutable }()

	// Case 1: the exec succeeds (stubbed) — the swap stays.
	var mu sync.Mutex
	var execCalls [][2]any
	oldExec := execSelf
	execSelf = func(path string, argv, env []string) error {
		mu.Lock()
		execCalls = append(execCalls, [2]any{path, argv})
		mu.Unlock()
		return nil // a successful exec never returns
	}
	defer func() { execSelf = oldExec }()
	cmd := agentproto.Command{
		ID: "up-1", Kind: "upgrade",
		Upgrade: &agentproto.UpgradeSpec{Version: "v9.9.9-test", SHA256: sha256Of(script)},
	}
	if err := a.upgradeTo(cmd); err != nil {
		t.Fatalf("upgradeTo: %v", err)
	}
	got, err := os.ReadFile(exePath)
	if err != nil {
		t.Fatalf("read exe: %v", err)
	}
	if string(got) != string(script) {
		t.Fatal("running binary was not replaced by the new one")
	}
	backup, err := os.ReadFile(exePath + ".bak")
	if err != nil || string(backup) != "old-binary" {
		t.Fatalf("backup = %q (err %v), want old-binary", backup, err)
	}
	mu.Lock()
	if len(execCalls) != 1 || execCalls[0][0] != exePath {
		t.Fatalf("exec calls = %+v, want one call with %s", execCalls, exePath)
	}
	mu.Unlock()

	// Case 2: the exec fails — the binary that was running before
	// the attempt is restored (reset to the pre-upgrade state first
	// so the restore target is unambiguous).
	if err := os.WriteFile(exePath, []byte("old-binary"), 0o755); err != nil {
		t.Fatalf("reset exe: %v", err)
	}
	if err := os.Remove(exePath + ".bak"); err != nil && !os.IsNotExist(err) {
		t.Fatalf("remove backup: %v", err)
	}
	execSelf = func(string, []string, []string) error { return fmt.Errorf("stub exec failure") }
	if err := a.upgradeTo(cmd); err == nil || !strings.Contains(err.Error(), "re-exec") {
		t.Fatalf("upgradeTo with failing exec: err = %v, want a re-exec error", err)
	}
	got, err = os.ReadFile(exePath)
	if err != nil {
		t.Fatalf("read exe after failed exec: %v", err)
	}
	if string(got) != "old-binary" {
		t.Fatal("failed exec did not restore the old binary")
	}
	if _, err := os.Stat(exePath + ".bak"); !os.IsNotExist(err) {
		t.Fatal("backup file left behind after restore")
	}
}

func TestUpgradeAlreadyCurrent(t *testing.T) {
	a := newRemoteAgent(remoteConfig{ConfigDir: t.TempDir()})
	reports := make(chan agentproto.UpgradeResult, 2)
	a.handleUpgrade(agentproto.Command{
		ID: "up-1", Kind: "upgrade",
		Upgrade: &agentproto.UpgradeSpec{Version: version, SHA256: "whatever"},
	}, func(res agentproto.UpgradeResult) { reports <- res })
	select {
	case r := <-reports:
		if r.Status != "succeeded" || r.TargetVersion != version {
			t.Fatalf("report = %+v, want succeeded for the running version", r)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no report for the already-current upgrade")
	}
}

func TestUpgradeDuplicateAndConcurrent(t *testing.T) {
	a := newRemoteAgent(remoteConfig{ConfigDir: t.TempDir()})
	// An upgrade to the same version already in progress: the
	// duplicate is ignored silently (no report at all).
	a.upgradeInProgress = "v9.9.9"
	reports := make(chan agentproto.UpgradeResult, 2)
	a.handleUpgrade(agentproto.Command{
		ID: "up-2", Kind: "upgrade",
		Upgrade: &agentproto.UpgradeSpec{Version: "v9.9.9", SHA256: "x"},
	}, func(res agentproto.UpgradeResult) { reports <- res })
	select {
	case r := <-reports:
		t.Fatalf("duplicate upgrade reported %+v, want silence", r)
	case <-time.After(200 * time.Millisecond):
	}
	// An upgrade to a different version while one is in progress:
	// refused.
	a.handleUpgrade(agentproto.Command{
		ID: "up-3", Kind: "upgrade",
		Upgrade: &agentproto.UpgradeSpec{Version: "v8.8.8", SHA256: "x"},
	}, func(res agentproto.UpgradeResult) { reports <- res })
	select {
	case r := <-reports:
		if r.Status != "failed" || !strings.Contains(r.Error, "already in progress") {
			t.Fatalf("report = %+v, want failed/already in progress", r)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no report for the concurrent upgrade")
	}
}

func TestHandleCommandDispatch(t *testing.T) {
	dir := t.TempDir()
	a := newRemoteAgent(remoteConfig{ConfigDir: dir, XrayBin: "xray"})
	a.entries = map[int64]stateEntry{
		1: {ConfigVersion: 3, Config: fakeDesired(t, 24443)},
	}
	var results []agentproto.Result
	var upgrades []agentproto.UpgradeResult
	reportResult := func(res agentproto.Result) { results = append(results, res) }
	reportUpgrade := func(res agentproto.UpgradeResult) { upgrades = append(upgrades, res) }

	// apply_config for an already-applied version: no-op success,
	// no upgrade report.
	a.handleCommand(agentproto.Command{
		ID: "cmd-1-v3", InboundID: 1, ConfigVersion: 3,
		Kind: "apply_config", DesiredConfig: fakeDesired(t, 24443),
	}, reportResult, reportUpgrade)
	if len(results) != 1 || !results[0].OK || len(upgrades) != 0 {
		t.Fatalf("apply dispatch: results=%+v upgrades=%+v", results, upgrades)
	}

	// upgrade to the running version: upgrade report only, and it
	// runs in a goroutine — wait for it.
	a.handleCommand(agentproto.Command{
		ID: "up-1", Kind: "upgrade",
		Upgrade: &agentproto.UpgradeSpec{Version: version, SHA256: "x"},
	}, reportResult, reportUpgrade)
	deadline := time.Now().Add(5 * time.Second)
	for len(upgrades) == 0 {
		if time.Now().After(deadline) {
			t.Fatal("upgrade dispatch produced no report")
		}
		time.Sleep(20 * time.Millisecond)
	}
	if len(results) != 1 || upgrades[0].Status != "succeeded" {
		t.Fatalf("upgrade dispatch: results=%+v upgrades=%+v", results, upgrades)
	}
}
