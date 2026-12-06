package xrayconf

import (
	"bufio"
	"io"
	"os"
	"strings"
)

// LogReadOptions bounds a log read (v0.2, ADR-021). Every bound is
// enforced server-side: the API never hands a caller an unbounded
// slice of the log file.
type LogReadOptions struct {
	// MaxLines caps the returned lines (the newest matches win).
	MaxLines int
	// MaxBytes caps how much of the file tail is read at all — a
	// runaway log cannot make one request read gigabytes.
	MaxBytes int64
	// Keyword filters lines by case-insensitive substring (""
	// matches everything).
	Keyword string
	// Level filters by Xray's log level tag, e.g. "warning" matches
	// lines carrying "[Warning]". "" matches everything; "warn" is
	// accepted as an alias for "warning".
	Level string
}

// LogReadResult is one bounded log read.
type LogReadResult struct {
	// Lines are the newest matching lines, oldest first.
	Lines []string `json:"lines"`
	// Matched is how many lines matched the filters in the bytes
	// read, before the MaxLines cut.
	Matched int `json:"matched"`
	// Truncated is true when Matched > len(Lines): the caller asked
	// for fewer lines than matched (or the MaxBytes window cut older
	// matches off — see windowTruncated).
	Truncated bool `json:"truncated"`
	// WindowTruncated is true when the MaxBytes window itself cut
	// the file: older lines exist that were never even scanned.
	WindowTruncated bool `json:"window_truncated"`
	// Exists is false when the log file does not exist yet (Xray
	// never started) — an empty result, not an error.
	Exists bool `json:"exists"`
}

// DefaultLogMaxLines / DefaultLogMaxBytes are the API defaults:
// 200 lines out of the newest 1 MiB of log.
const (
	DefaultLogMaxLines = 200
	DefaultLogMaxBytes = int64(1 << 20)
	MaxLogLines        = 1000
)

// ReadLogTail reads the tail of an Xray log file with filtering.
// The path is always the caller's own configured log file — there is
// no user-controlled path in this API, so no traversal is possible.
// A missing file returns Exists=false, not an error.
func ReadLogTail(path string, opts LogReadOptions) (LogReadResult, error) {
	var res LogReadResult
	if opts.MaxLines <= 0 {
		opts.MaxLines = DefaultLogMaxLines
	}
	if opts.MaxLines > MaxLogLines {
		opts.MaxLines = MaxLogLines
	}
	if opts.MaxBytes <= 0 {
		opts.MaxBytes = DefaultLogMaxBytes
	}
	f, err := os.Open(path)
	if err != nil {
		if os.IsNotExist(err) {
			return res, nil
		}
		return res, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return res, err
	}
	res.Exists = true
	start := int64(0)
	if st.Size() > opts.MaxBytes {
		start = st.Size() - opts.MaxBytes
		res.WindowTruncated = true
	}
	if _, err := f.Seek(start, io.SeekStart); err != nil {
		return res, err
	}
	// When the window starts mid-line, the first partial line is
	// dropped: it is the tail of a line whose head was cut off, and
	// showing a fragment would look like a corrupt log entry.
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	keyword := strings.ToLower(opts.Keyword)
	levelTag := logLevelTag(opts.Level)
	matched := make([]string, 0, opts.MaxLines)
	skippedFirst := start == 0
	for sc.Scan() {
		line := sc.Text()
		if !skippedFirst {
			skippedFirst = true
			continue
		}
		if keyword != "" && !strings.Contains(strings.ToLower(line), keyword) {
			continue
		}
		if levelTag != "" && !strings.Contains(line, levelTag) {
			continue
		}
		matched = append(matched, line)
	}
	if err := sc.Err(); err != nil {
		return res, err
	}
	res.Matched = len(matched)
	if len(matched) > opts.MaxLines {
		res.Truncated = true
		matched = matched[len(matched)-opts.MaxLines:]
	}
	res.Lines = matched
	return res, nil
}

// logLevelTag maps a requested level to the tag Xray writes in its
// log lines ("[Warning]", "[Error]" ...). Xray levels are Debug /
// Info / Warning / Error; the match is case-sensitive on the tag
// itself because the tag is machine-written, while the input is
// normalized first.
func logLevelTag(level string) string {
	switch strings.ToLower(strings.TrimSpace(level)) {
	case "":
		return ""
	case "debug":
		return "[Debug]"
	case "info":
		return "[Info]"
	case "warning", "warn":
		return "[Warning]"
	case "error":
		return "[Error]"
	default:
		// An unknown level matches nothing rather than everything:
		// the caller asked for a filter that cannot be satisfied.
		return "[__no_such_level__]"
	}
}
