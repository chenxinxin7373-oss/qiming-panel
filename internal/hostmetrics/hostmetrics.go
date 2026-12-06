// Package hostmetrics collects host resource usage — CPU, memory and
// disk — from the Linux kernel, using only the standard library:
// /proc/stat and /proc/meminfo for CPU and memory, syscall.Statfs
// for the root filesystem. No cgo and no external dependencies, so
// the Agent binary stays self-contained and the Master can use the
// same collector for its own host.
//
// Every field is a pointer: nil means "unavailable", never a faked
// zero. CPU% is a delta between two /proc/stat reads, so the first
// Collect on a Sampler has no CPU value (it only seeds the baseline)
// while memory and disk — absolute reads — are available at once.
// On a non-Linux host /proc does not exist and every field is nil;
// the callers show "—" instead of inventing numbers.
package hostmetrics

import (
	"bufio"
	"os"
	"strconv"
	"strings"
	"sync"
	"syscall"
)

// Metrics is one host snapshot. A nil field was not measurable at
// this sample (first CPU sample, /proc missing, empty filesystem).
type Metrics struct {
	CPUPercent  *float64
	MemPercent  *float64
	DiskPercent *float64
}

// Sampler is a stateful CPU sampler: it keeps the previous /proc/stat
// counters so Collect can report the CPU share since the last call.
// Safe for concurrent use; the mutex also serialises the baseline,
// so two callers racing a Collect still get consistent deltas.
// Paths default to the live system; tests override them.
type Sampler struct {
	mu sync.Mutex
	// prev is the last aggregate CPU reading (total, idle). Nil
	// until the first Collect seeds it.
	prev     *[2]uint64
	statPath string
	memPath  string
	rootPath string
}

// NewSampler builds a Sampler reading the live system.
func NewSampler() *Sampler {
	return &Sampler{statPath: "/proc/stat", memPath: "/proc/meminfo", rootPath: "/"}
}

// Collect reads one snapshot. It never returns an error: every
// unreadable source degrades to a nil field, and the caller decides
// what "unknown" looks like. A nil CPU on the first call is normal
// (no baseline yet), not a failure.
func (s *Sampler) Collect() Metrics {
	s.mu.Lock()
	defer s.mu.Unlock()
	var m Metrics
	if total, idle, ok := readCPUStat(s.statPath); ok {
		if s.prev != nil && total > s.prev[0] {
			busy := float64((total - s.prev[0]) - (idle - s.prev[1]))
			pct := 100 * busy / float64(total-s.prev[0])
			if pct < 0 {
				pct = 0
			}
			if pct > 100 {
				pct = 100
			}
			m.CPUPercent = &pct
		}
		s.prev = &[2]uint64{total, idle}
	}
	m.MemPercent = readMemPercent(s.memPath)
	m.DiskPercent = readDiskPercent(s.rootPath)
	return m
}

// readCPUStat parses the aggregate "cpu " line of /proc/stat and
// returns (total, idle) jiffies: total is every counter summed,
// idle is idle + iowait. ok=false when the file or the line is
// unreadable (non-Linux, truncated read).
func readCPUStat(path string) (total, idle uint64, ok bool) {
	f, err := os.Open(path)
	if err != nil {
		return 0, 0, false
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		if !strings.HasPrefix(line, "cpu ") {
			continue
		}
		fields := strings.Fields(line)[1:]
		if len(fields) < 4 {
			return 0, 0, false
		}
		var sum uint64
		for i, fs := range fields {
			v, err := strconv.ParseUint(fs, 10, 64)
			if err != nil {
				return 0, 0, false
			}
			sum += v
			// idle is field 4, iowait field 5 (0-based 3, 4).
			if i == 3 || i == 4 {
				idle += v
			}
		}
		return sum, idle, true
	}
	return 0, 0, false
}

// readMemPercent returns 100 * (1 - MemAvailable / MemTotal) from
// /proc/meminfo, or nil when either value is missing. MemAvailable
// (Linux >= 3.14) is the honest "free for new work" figure; MemFree
// alone would overstate usage by ignoring reclaimable cache.
func readMemPercent(path string) *float64 {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var total, avail uint64
	var haveTotal, haveAvail bool
	for _, line := range strings.Split(string(raw), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		v, err := strconv.ParseUint(fields[1], 10, 64)
		if err != nil {
			continue
		}
		switch fields[0] {
		case "MemTotal:":
			total, haveTotal = v, true
		case "MemAvailable:":
			avail, haveAvail = v, true
		}
	}
	if !haveTotal || !haveAvail || total == 0 || avail > total {
		return nil
	}
	pct := 100 * (1 - float64(avail)/float64(total))
	return &pct
}

// readDiskPercent returns 100 * used / total for the filesystem
// holding path (the panel root), or nil when it cannot be stat'ed
// or reports no blocks. Bfree (not Bavail) is used: the panel runs
// as root on its own host, and reserved blocks are still the
// filesystem's, not free space.
func readDiskPercent(path string) *float64 {
	var st syscall.Statfs_t
	if err := syscall.Statfs(path, &st); err != nil {
		return nil
	}
	if st.Blocks == 0 {
		return nil
	}
	pct := 100 * (1 - float64(st.Bfree)/float64(st.Blocks))
	return &pct
}
