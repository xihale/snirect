package cli

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"os/signal"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/spf13/cobra"
	"github.com/xihale/snirect/internal/config"
	"github.com/xihale/snirect/internal/service"
)

// Package-level seams for deterministic unit tests.
var (
	defaultServiceLogPathFn = func() (string, error) { return config.DefaultServiceLogPathFor(cliGOOS()) }
	runJournalctlFn         = runJournalctl
	runJournalctlFilteredFn = runJournalctlFiltered
	followPollInterval      = 200 * time.Millisecond
	logNowFn                = time.Now
)

var (
	logsCmd        = newLogsCommand()
	serviceLogsCmd = newLogsCommand()
)

func newLogsCommand() *cobra.Command {
	var (
		follow bool
		lines  int
		level  string
		grep   string
		since  string
	)

	cmd := &cobra.Command{
		Use:   "logs",
		Short: "View and follow service logs",
		Long: `View and follow Snirect service logs.

If 'logfile' is set in config.toml, logs are read from that file (relative paths
are resolved against the Snirect config directory). Otherwise:
  Linux:   reads from systemd journald (journalctl --user -u snirect)
  macOS:   reads ~/Library/Logs/snirect/snirect.log
  Windows: reads %LOCALAPPDATA%\snirect\Logs\snirect.log`,
		RunE: func(cmd *cobra.Command, args []string) error {
			baseCtx := cmd.Context()
			if baseCtx == nil {
				baseCtx = context.Background()
			}
			ctx, stop := signal.NotifyContext(baseCtx, os.Interrupt, syscall.SIGTERM)
			defer stop()
			filter, err := parseLogFilter(level, grep, since, logNowFn())
			if err != nil {
				return err
			}
			return runLogsWithFilter(ctx, cmd.OutOrStdout(), cmd.ErrOrStderr(), lines, follow, filter)
		},
	}

	cmd.Flags().BoolVarP(&follow, "follow", "f", false, "Follow log output")
	cmd.Flags().IntVarP(&lines, "lines", "n", 100, "Number of lines to show from the end of the logs")
	cmd.Flags().StringVar(&level, "level", "", "Minimum log level to show (debug, info, warn, error)")
	cmd.Flags().StringVar(&grep, "grep", "", "Filter lines containing this substring (case-insensitive)")
	cmd.Flags().StringVar(&since, "since", "", "Show logs since duration (e.g. 15m) or RFC3339 timestamp")

	return cmd
}

type logFilter struct {
	hasLevel  bool
	minLevel  slog.Level
	grepLower string
	hasSince  bool
	sinceTime time.Time
	now       time.Time
}

func (f logFilter) isEmpty() bool {
	return !f.hasLevel && f.grepLower == "" && !f.hasSince
}

func parseLogFilter(levelStr, grepStr, sinceStr string, now time.Time) (logFilter, error) {
	if now.IsZero() {
		now = time.Now()
	}
	f := logFilter{
		grepLower: strings.ToLower(grepStr),
		now:       now,
	}

	if lvl := strings.TrimSpace(levelStr); lvl != "" {
		parsed, ok := parseLevelName(lvl)
		if !ok {
			return logFilter{}, fmt.Errorf("invalid --level %q: expected debug, info, warn, or error", levelStr)
		}
		f.hasLevel = true
		f.minLevel = parsed
	}

	if s := strings.TrimSpace(sinceStr); s != "" {
		if d, err := time.ParseDuration(s); err == nil {
			if d <= 0 {
				return logFilter{}, fmt.Errorf("invalid --since %q: duration must be positive", sinceStr)
			}
			f.hasSince = true
			f.sinceTime = now.Add(-d)
		} else if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
			f.hasSince = true
			f.sinceTime = t
		} else {
			return logFilter{}, fmt.Errorf("invalid --since %q: expected Go duration (e.g. 15m) or RFC3339 timestamp", sinceStr)
		}
	}

	return f, nil
}

func parseLevelName(s string) (slog.Level, bool) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "debug":
		return slog.LevelDebug, true
	case "info":
		return slog.LevelInfo, true
	case "warn", "warning":
		return slog.LevelWarn, true
	case "error":
		return slog.LevelError, true
	default:
		return 0, false
	}
}

var (
	ansiEscapeRe  = regexp.MustCompile(`\x1b\[[0-9;]*[a-zA-Z]`)
	consoleTimeRe = regexp.MustCompile(`\[(\d{2}:\d{2}:\d{2})\]`)
	consoleLvlRe  = regexp.MustCompile(`\[(DEBUG|INFO|WARN|WARNING|ERROR)\]`)
	slogLevelRe   = regexp.MustCompile(`(?:^|\s)level=(DEBUG|INFO|WARN|WARNING|ERROR)(?:\s|$)`)
)

func stripANSI(s string) string {
	if !strings.ContainsRune(s, '\x1b') {
		return s
	}
	return ansiEscapeRe.ReplaceAllString(s, "")
}

func parseLogLevel(plain string) (slog.Level, bool) {
	if m := slogLevelRe.FindStringSubmatch(plain); len(m) == 2 {
		return parseLevelName(m[1])
	}
	if m := consoleLvlRe.FindStringSubmatch(plain); len(m) == 2 {
		return parseLevelName(m[1])
	}
	return 0, false
}

func parseLogTimestamp(plain string, now time.Time) (time.Time, bool) {
	if now.IsZero() {
		now = time.Now()
	}
	loc := now.Location()

	// slog text format: time="2006/01/02 15:04:05" or time=2006-01-02T15:04:05Z
	if idx := strings.Index(plain, "time="); idx >= 0 && (idx == 0 || plain[idx-1] == ' ') {
		rest := plain[idx+len("time="):]
		var val string
		if strings.HasPrefix(rest, "\"") {
			if end := strings.IndexByte(rest[1:], '"'); end >= 0 {
				val = rest[1 : 1+end]
			}
		} else {
			if end := strings.IndexByte(rest, ' '); end >= 0 {
				val = rest[:end]
			} else {
				val = rest
			}
		}
		if val != "" {
			if t, err := time.ParseInLocation("2006/01/02 15:04:05", val, loc); err == nil {
				return t, true
			}
			if t, err := time.Parse(time.RFC3339Nano, val); err == nil {
				return t, true
			}
		}
	}

	// Console format: [15:04:05] (possibly preceded by journalctl syslog prefix)
	if m := consoleTimeRe.FindStringSubmatch(plain); len(m) == 2 {
		if tod, err := time.Parse("15:04:05", m[1]); err == nil {
			t := time.Date(now.Year(), now.Month(), now.Day(), tod.Hour(), tod.Minute(), tod.Second(), 0, loc)
			if t.After(now.Add(time.Minute)) {
				t = t.AddDate(0, 0, -1)
			}
			return t, true
		}
	}

	return time.Time{}, false
}

func (f logFilter) match(line string) bool {
	if f.isEmpty() {
		return true
	}
	plain := strings.TrimRight(stripANSI(line), "\r\n")
	if f.hasLevel {
		lvl, ok := parseLogLevel(plain)
		if !ok || lvl < f.minLevel {
			return false
		}
	}
	if f.hasSince {
		ts, ok := parseLogTimestamp(plain, f.now)
		if !ok || ts.Before(f.sinceTime) {
			return false
		}
	}
	if f.grepLower != "" {
		if !strings.Contains(strings.ToLower(plain), f.grepLower) {
			return false
		}
	}
	return true
}

func runLogs(ctx context.Context, out, errOut io.Writer, lines int, follow bool) error {
	return runLogsWithFilter(ctx, out, errOut, lines, follow, logFilter{})
}

func runLogsWithFilter(ctx context.Context, out, errOut io.Writer, lines int, follow bool, filter logFilter) error {
	if lines < 0 {
		return fmt.Errorf("--lines must be >= 0, got %d", lines)
	}

	prof := loadCLIRuntime(nil, runtimeLoadOptions{resolveLogs: true})
	if prof.configErr != nil {
		return prof.configErr
	}
	if prof.logSrcErr != nil {
		return fmt.Errorf("resolving default service log path: %w", prof.logSrcErr)
	}

	switch prof.logSource.kind {
	case logSourceFile:
		if err := tailLogFileFiltered(ctx, prof.logSource.path, lines, follow, filter, out); err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return fmt.Errorf("log file %s does not exist yet; start snirect (or run 'snirect service install') or update 'logfile' in config.toml", prof.logSource.path)
			}
			return err
		}
		return nil
	case logSourceJournalctl:
		if filter.isEmpty() {
			return runJournalctlFn(ctx, lines, follow, out, errOut)
		}
		return runJournalctlFilteredFn(ctx, lines, follow, filter, out, errOut)
	case logSourceServiceLog:
		if err := tailLogFileFiltered(ctx, prof.logSource.path, lines, follow, filter, out); err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return fmt.Errorf("service log file %s does not exist yet; run 'snirect service install' to start the background service, or set 'logfile' in config.toml", prof.logSource.path)
			}
			return err
		}
		return nil
	default:
		if cliGOOS() == "darwin" || cliGOOS() == "windows" {
			return fmt.Errorf("no default service log path available; set 'logfile' in config.toml")
		}
		return fmt.Errorf("no default service log source on %s; set 'logfile' in config.toml", cliGOOS())
	}
}

func runJournalctl(ctx context.Context, lines int, follow bool, out, errOut io.Writer) error {
	return runJournalctlFiltered(ctx, lines, follow, logFilter{}, out, errOut)
}

func buildJournalctlArgs(lines int, follow bool, filter logFilter) []string {
	args := []string{"--user", "-u", service.ServiceName, "-n", strconv.Itoa(lines)}
	if follow {
		args = append(args, "-f")
	}
	if filter.hasSince {
		args = append(args, "--since", filter.sinceTime.UTC().Format("2006-01-02 15:04:05 UTC"))
	}
	return args
}

func runJournalctlFiltered(ctx context.Context, lines int, follow bool, filter logFilter, out, errOut io.Writer) error {
	journalctlPath, err := exec.LookPath("journalctl")
	if err != nil {
		return fmt.Errorf("journalctl is not available; run 'snirect service install' on a systemd system or set 'logfile' in config.toml: %w", err)
	}

	args := buildJournalctlArgs(lines, follow, filter)
	c := exec.CommandContext(ctx, journalctlPath, args...)
	c.Stderr = errOut

	if !filter.hasLevel && filter.grepLower == "" {
		c.Stdout = out
		if err := c.Run(); err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return fmt.Errorf("journalctl failed: %w (ensure the service is installed with 'snirect service install' or set 'logfile' in config.toml)", err)
		}
		return nil
	}

	stdout, err := c.StdoutPipe()
	if err != nil {
		return fmt.Errorf("journalctl stdout pipe: %w", err)
	}
	if err := c.Start(); err != nil {
		return fmt.Errorf("journalctl failed: %w (ensure the service is installed with 'snirect service install' or set 'logfile' in config.toml)", err)
	}

	stdoutFilter := logFilter{
		hasLevel:  filter.hasLevel,
		minLevel:  filter.minLevel,
		grepLower: filter.grepLower,
		now:       filter.now,
	}
	copyErr := filterLogStream(stdout, out, stdoutFilter)
	waitErr := c.Wait()
	if ctx.Err() != nil {
		return nil
	}
	if copyErr != nil {
		return copyErr
	}
	if waitErr != nil {
		return fmt.Errorf("journalctl failed: %w (ensure the service is installed with 'snirect service install' or set 'logfile' in config.toml)", waitErr)
	}
	return nil
}

func filterLogStream(r io.Reader, w io.Writer, filter logFilter) error {
	br := bufio.NewReader(r)
	for {
		line, err := br.ReadString('\n')
		if len(line) > 0 && filter.match(line) {
			if _, werr := io.WriteString(w, line); werr != nil {
				return werr
			}
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
	}
}

func tailLogFile(ctx context.Context, path string, lines int, follow bool, out io.Writer) error {
	return tailLogFileFiltered(ctx, path, lines, follow, logFilter{}, out)
}

func tailLogFileFiltered(ctx context.Context, path string, lines int, follow bool, filter logFilter, out io.Writer) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer func() {
		if f != nil {
			_ = f.Close()
		}
	}()

	info, err := f.Stat()
	if err != nil {
		return err
	}
	size := info.Size()
	offset := size

	if filter.isEmpty() {
		if lines > 0 && size > 0 {
			start, err := findTailStartOffset(f, size, lines)
			if err != nil {
				return err
			}
			if _, err := f.Seek(start, io.SeekStart); err != nil {
				return err
			}
			n, err := io.Copy(out, io.LimitReader(f, size-start))
			if err != nil {
				return err
			}
			offset = start + n
		} else if size > 0 {
			if _, err := f.Seek(size, io.SeekStart); err != nil {
				return err
			}
		}
	} else {
		if lines > 0 && size > 0 {
			matched, err := tailFilteredLinesBackward(f, size, lines, filter)
			if err != nil {
				return err
			}
			for _, line := range matched {
				if _, werr := io.WriteString(out, line); werr != nil {
					return werr
				}
			}
			if _, err := f.Seek(size, io.SeekStart); err != nil {
				return err
			}
			offset = size
		} else if size > 0 {
			if _, err := f.Seek(size, io.SeekStart); err != nil {
				return err
			}
		}
	}

	if !follow {
		return nil
	}

	ticker := time.NewTicker(followPollInterval)
	defer ticker.Stop()

	var (
		readBuf []byte
		pending []byte
	)
	if !filter.isEmpty() {
		readBuf = make([]byte, logReadChunkSize)
	}
	resetPending := func() {
		if cap(pending) > 2*logReadChunkSize {
			pending = nil
		} else {
			pending = pending[:0]
		}
	}

	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
			curInfo, statErr := os.Stat(path)
			openInfo, openStatErr := f.Stat()
			if statErr == nil && openStatErr == nil && !os.SameFile(curInfo, openInfo) {
				newFile, openErr := os.Open(path)
				if openErr == nil {
					_ = f.Close()
					f = newFile
					offset = 0
					resetPending()
				}
			} else if openStatErr == nil && openInfo.Size() < offset {
				if _, err := f.Seek(0, io.SeekStart); err != nil {
					return err
				}
				offset = 0
				resetPending()
			}

			if filter.isEmpty() {
				n, err := io.Copy(out, f)
				offset += n
				if err != nil {
					return err
				}
				continue
			}

			for {
				if ctx.Err() != nil {
					return nil
				}
				n, rerr := f.Read(readBuf)
				if n > 0 {
					offset += int64(n)
					pending = append(pending, readBuf[:n]...)
					start := 0
					for {
						rel := bytes.IndexByte(pending[start:], '\n')
						if rel < 0 {
							break
						}
						end := start + rel + 1
						line := string(pending[start:end])
						if filter.match(line) {
							if _, werr := io.WriteString(out, line); werr != nil {
								return werr
							}
						}
						start = end
					}
					if start > 0 {
						remaining := copy(pending, pending[start:])
						if remaining == 0 && cap(pending) > 2*logReadChunkSize {
							pending = nil
						} else {
							pending = pending[:remaining]
						}
					}
				}
				if rerr != nil {
					if errors.Is(rerr, io.EOF) {
						break
					}
					return rerr
				}
				if n == 0 {
					break
				}
			}
		}
	}
}

const logReadChunkSize = 32 * 1024

func tailFilteredLinesBackward(f *os.File, size int64, lines int, filter logFilter) ([]string, error) {
	if lines <= 0 || size <= 0 {
		return nil, nil
	}

	buf := make([]byte, logReadChunkSize)
	initCap := min(lines, 1024)
	matched := make([]string, 0, initCap)
	var carry []byte

	pos := size
	for pos > 0 {
		readSize := min(pos, int64(logReadChunkSize))
		pos -= readSize
		n, err := f.ReadAt(buf[:readSize], pos)
		if err != nil && !errors.Is(err, io.EOF) {
			return nil, err
		}
		if n == 0 {
			continue
		}

		data := buf[:n]
		lineEnd := len(data)
		scanEnd := len(data)
		for {
			nl := bytes.LastIndexByte(data[:scanEnd], '\n')
			if nl < 0 {
				break
			}
			if lineEnd > nl+1 || len(carry) > 0 {
				var line string
				if len(carry) == 0 {
					line = string(data[nl+1 : lineEnd])
				} else {
					var sb strings.Builder
					sb.Grow((lineEnd - (nl + 1)) + len(carry))
					sb.Write(data[nl+1 : lineEnd])
					sb.Write(carry)
					line = sb.String()
					carry = carry[:0]
				}
				if filter.match(line) {
					matched = append(matched, line)
					if len(matched) == lines {
						return reverseLines(matched), nil
					}
				}
			}
			lineEnd = nl + 1
			scanEnd = nl
		}

		if lineEnd > 0 {
			if len(carry) == 0 {
				carry = append(carry[:0], data[:lineEnd]...)
			} else {
				newCarry := make([]byte, lineEnd+len(carry))
				copy(newCarry, data[:lineEnd])
				copy(newCarry[lineEnd:], carry)
				carry = newCarry
			}
		}
	}

	if len(carry) > 0 && len(matched) < lines {
		line := string(carry)
		if filter.match(line) {
			matched = append(matched, line)
		}
	}

	return reverseLines(matched), nil
}

func reverseLines(lines []string) []string {
	for i, j := 0, len(lines)-1; i < j; i, j = i+1, j-1 {
		lines[i], lines[j] = lines[j], lines[i]
	}
	return lines
}

func findTailStartOffset(f *os.File, size int64, lines int) (int64, error) {
	if lines <= 0 || size <= 0 {
		return size, nil
	}

	const chunkSize int64 = logReadChunkSize
	buf := make([]byte, chunkSize)

	end := size
	var lastByte [1]byte
	if _, err := f.ReadAt(lastByte[:], size-1); err != nil {
		return 0, err
	}
	if lastByte[0] == '\n' {
		end = size - 1
	}

	newlinesFound := 0
	pos := end
	for pos > 0 {
		readSize := chunkSize
		if pos < readSize {
			readSize = pos
		}
		pos -= readSize
		n, err := f.ReadAt(buf[:readSize], pos)
		if err != nil && !errors.Is(err, io.EOF) {
			return 0, err
		}
		for i := n - 1; i >= 0; i-- {
			if buf[i] == '\n' {
				newlinesFound++
				if newlinesFound == lines {
					return pos + int64(i) + 1, nil
				}
			}
		}
	}
	return 0, nil
}
