package xrayconf

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeLog(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "xray.log")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write log: %v", err)
	}
	return path
}

const sampleLog = `2026-12-06T10:00:00Z [Info] xray started
2026-12-06T10:00:01Z [Warning] failed to read config, retrying
2026-12-06T10:00:02Z [Error] inbound 443 bind failed: address in use
2026-12-06T10:00:03Z [Info] inbound 443 listening
2026-12-06T10:00:04Z [Debug] reality handshake ok
2026-12-06T10:00:05Z [Warning] failed to dial upstream
`

func TestReadLogTailBasic(t *testing.T) {
	path := writeLog(t, sampleLog)
	res, err := ReadLogTail(path, LogReadOptions{MaxLines: 200})
	if err != nil {
		t.Fatalf("ReadLogTail: %v", err)
	}
	if !res.Exists || res.Matched != 6 || len(res.Lines) != 6 {
		t.Fatalf("exists=%v matched=%d lines=%d", res.Exists, res.Matched, len(res.Lines))
	}
	if !strings.Contains(res.Lines[0], "xray started") || !strings.Contains(res.Lines[5], "failed to dial") {
		t.Fatalf("lines out of order: %v", res.Lines)
	}
}

func TestReadLogTailMissingFile(t *testing.T) {
	res, err := ReadLogTail(filepath.Join(t.TempDir(), "xray.log"), LogReadOptions{})
	if err != nil {
		t.Fatalf("ReadLogTail: %v", err)
	}
	if res.Exists || len(res.Lines) != 0 {
		t.Fatalf("missing file must be Exists=false with no lines: %+v", res)
	}
}

func TestReadLogTailFilters(t *testing.T) {
	path := writeLog(t, sampleLog)
	// Keyword (case-insensitive substring).
	res, err := ReadLogTail(path, LogReadOptions{Keyword: "FAILED"})
	if err != nil {
		t.Fatalf("ReadLogTail: %v", err)
	}
	if res.Matched != 3 {
		t.Fatalf("keyword matched=%d, want 3", res.Matched)
	}
	// Level.
	res, err = ReadLogTail(path, LogReadOptions{Level: "warning"})
	if err != nil {
		t.Fatalf("ReadLogTail: %v", err)
	}
	if res.Matched != 2 {
		t.Fatalf("level warning matched=%d, want 2", res.Matched)
	}
	res, err = ReadLogTail(path, LogReadOptions{Level: "warn"})
	if err != nil || res.Matched != 2 {
		t.Fatalf("level warn alias matched=%d, err=%v", res.Matched, err)
	}
	// Unknown level matches nothing, not everything.
	res, err = ReadLogTail(path, LogReadOptions{Level: "trace"})
	if err != nil || res.Matched != 0 {
		t.Fatalf("unknown level matched=%d, err=%v", res.Matched, err)
	}
	// Combined filters.
	res, err = ReadLogTail(path, LogReadOptions{Keyword: "failed", Level: "error"})
	if err != nil || res.Matched != 1 {
		t.Fatalf("combined matched=%d, err=%v", res.Matched, err)
	}
}

func TestReadLogTailCaps(t *testing.T) {
	path := writeLog(t, sampleLog)
	// Line cap keeps the newest lines.
	res, err := ReadLogTail(path, LogReadOptions{MaxLines: 2})
	if err != nil {
		t.Fatalf("ReadLogTail: %v", err)
	}
	if !res.Truncated || res.Matched != 6 || len(res.Lines) != 2 {
		t.Fatalf("cap: %+v", res)
	}
	if !strings.Contains(res.Lines[1], "failed to dial") {
		t.Fatalf("cap must keep the newest lines: %v", res.Lines)
	}
	// Line cap above the max is clamped, not an error.
	res, err = ReadLogTail(path, LogReadOptions{MaxLines: 99999})
	if err != nil || len(res.Lines) != 6 {
		t.Fatalf("over-max lines: lines=%d err=%v", len(res.Lines), err)
	}
	// Byte window: only the tail is scanned, and the first partial
	// line is dropped. The 64-byte window covers the tail marker
	// plus the one complete line before it; the fragment cut off
	// mid-line at the window start must not appear.
	big := strings.Repeat("x", 100) + "\n"
	for i := 0; i < 50; i++ {
		big += "line " + strings.Repeat("y", 10) + "\n"
	}
	big += "2026-12-06T10:00:00Z [Info] tail marker\n"
	path2 := writeLog(t, big)
	res, err = ReadLogTail(path2, LogReadOptions{MaxLines: 1000, MaxBytes: 64})
	if err != nil {
		t.Fatalf("ReadLogTail: %v", err)
	}
	if !res.WindowTruncated {
		t.Fatal("small byte window must report WindowTruncated")
	}
	if len(res.Lines) != 2 || !strings.Contains(res.Lines[1], "tail marker") {
		t.Fatalf("window must keep only complete tail lines: %v", res.Lines)
	}
	for _, line := range res.Lines {
		if line == "yyyyyy" || strings.HasPrefix(line, "yyyy") {
			t.Fatalf("window leaked a mid-line fragment: %q", line)
		}
	}
}
