package hostmetrics

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestCPUDeltat(t *testing.T) {
	dir := t.TempDir()
	statPath := filepath.Join(dir, "stat")
	// Two snapshots of the aggregate cpu line: user 100->150,
	// idle 800->820 (iowait 10->10). Total 1000->1070 (delta 70),
	// idle 810->830 (delta 20) => busy 50/70 = 71.4%.
	snap1 := "cpu  100 0 50 800 10 0 0 0 0 0\n"
	snap2 := "cpu  150 0 50 820 10 0 0 0 0 0\n"
	if err := os.WriteFile(statPath, []byte(snap1), 0o600); err != nil {
		t.Fatal(err)
	}
	s := &Sampler{statPath: statPath, memPath: filepath.Join(dir, "missing"), rootPath: filepath.Join(dir, "missing")}
	m1 := s.Collect()
	if m1.CPUPercent != nil {
		t.Fatalf("first Collect CPU = %v, want nil (no baseline yet)", *m1.CPUPercent)
	}
	if m1.MemPercent != nil || m1.DiskPercent != nil {
		t.Fatalf("missing meminfo/disk must be nil: %+v", m1)
	}
	if err := os.WriteFile(statPath, []byte(snap2), 0o600); err != nil {
		t.Fatal(err)
	}
	m2 := s.Collect()
	if m2.CPUPercent == nil {
		t.Fatal("second Collect CPU is nil, want a delta")
	}
	got := *m2.CPUPercent
	// 50/70 = 71.428...
	if got < 71.4 || got > 71.5 {
		t.Fatalf("CPU = %v, want ~71.43", got)
	}
	// No movement between samples: total delta 0 => CPU nil again,
	// not a division by zero or a faked 0.
	m3 := s.Collect()
	if m3.CPUPercent != nil {
		t.Fatalf("unchanged counters CPU = %v, want nil", *m3.CPUPercent)
	}
}

func TestMemPercent(t *testing.T) {
	dir := t.TempDir()
	memPath := filepath.Join(dir, "meminfo")
	// MemTotal 1000000 kB, MemAvailable 250000 kB => 75% used.
	if err := os.WriteFile(memPath, []byte("MemTotal:       1000000 kB\nMemFree:         100000 kB\nMemAvailable:    250000 kB\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	s := &Sampler{statPath: filepath.Join(dir, "missing"), memPath: memPath, rootPath: filepath.Join(dir, "missing")}
	m := s.Collect()
	if m.MemPercent == nil || *m.MemPercent != 75 {
		t.Fatalf("Mem = %v, want 75", m.MemPercent)
	}
	if m.CPUPercent != nil || m.DiskPercent != nil {
		t.Fatalf("missing cpu/disk must be nil: %+v", m)
	}
	// No MemAvailable: unknown, not a guess from MemFree.
	if err := os.WriteFile(memPath, []byte("MemTotal:       1000000 kB\nMemFree:         100000 kB\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if m := s.Collect(); m.MemPercent != nil {
		t.Fatalf("Mem without MemAvailable = %v, want nil", *m.MemPercent)
	}
}

func TestDiskPercent(t *testing.T) {
	dir := t.TempDir()
	s := &Sampler{statPath: filepath.Join(dir, "missing"), memPath: filepath.Join(dir, "missing"), rootPath: dir}
	m := s.Collect()
	if m.DiskPercent == nil {
		t.Fatal("Disk on a real temp dir is nil")
	}
	if *m.DiskPercent < 0 || *m.DiskPercent > 100 {
		t.Fatalf("Disk = %v, want 0..100", *m.DiskPercent)
	}
	// A nonexistent path is unknown, not an error and not 0.
	s2 := &Sampler{statPath: filepath.Join(dir, "missing"), memPath: filepath.Join(dir, "missing"), rootPath: filepath.Join(dir, "no-such-dir")}
	if m := s2.Collect(); m.DiskPercent != nil {
		t.Fatalf("Disk on a missing path = %v, want nil", *m.DiskPercent)
	}
}

func TestCollectLiveSystem(t *testing.T) {
	// The sandbox is Linux with /proc: memory and disk must read.
	// CPU is nil on the first call (no baseline) and present on
	// the second. This test pins the real paths, not fixtures.
	s := NewSampler()
	m1 := s.Collect()
	if m1.MemPercent == nil {
		t.Fatal("live Mem is nil on a Linux host")
	}
	if m1.DiskPercent == nil {
		t.Fatal("live Disk is nil on a Linux host")
	}
	if m1.CPUPercent != nil {
		t.Fatalf("first live Collect CPU = %v, want nil (no baseline)", *m1.CPUPercent)
	}
	m2 := s.Collect()
	// The two reads may land in the same kernel jiffy (identical
	// counters => nil is the correct answer, not a bug): retry
	// briefly until the counters move.
	for i := 0; i < 10 && m2.CPUPercent == nil; i++ {
		time.Sleep(10 * time.Millisecond)
		m2 = s.Collect()
	}
	if m2.CPUPercent == nil {
		t.Fatal("second live Collect CPU is nil")
	}
	if *m2.CPUPercent < 0 || *m2.CPUPercent > 100 {
		t.Fatalf("live CPU = %v, want 0..100", *m2.CPUPercent)
	}
}
