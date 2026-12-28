package cli

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/spf13/cobra"
	"github.com/xihale/snirect/internal/config"
)

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func resetLogSeams(t *testing.T) {
	t.Helper()
	resetCLISeams(t)
	origDefaultPath := defaultServiceLogPathFn
	origJournalctl := runJournalctlFn
	origJournalctlFiltered := runJournalctlFilteredFn
	origPoll := followPollInterval
	origNow := logNowFn

	t.Cleanup(func() {
		defaultServiceLogPathFn = origDefaultPath
		runJournalctlFn = origJournalctl
		runJournalctlFilteredFn = origJournalctlFiltered
		followPollInterval = origPoll
		logNowFn = origNow
	})
}

func TestLogsCommandRegisteredOnRootAndService(t *testing.T) {
	foundRoot := false
	for _, c := range rootCmd.Commands() {
		if c.Name() == "logs" {
			foundRoot = true
			if c.Flags().Lookup("follow") == nil || c.Flags().ShorthandLookup("f") == nil {
				t.Fatal("root logs command missing -f/--follow flag")
			}
			if c.Flags().Lookup("lines") == nil || c.Flags().ShorthandLookup("n") == nil {
				t.Fatal("root logs command missing -n/--lines flag")
			}
		}
	}
	if !foundRoot {
		t.Fatal("logs command not registered on rootCmd")
	}

	foundSvc := false
	for _, c := range serviceCmd.Commands() {
		if c.Name() == "logs" {
			foundSvc = true
			if c.Flags().Lookup("follow") == nil || c.Flags().Lookup("lines") == nil {
				t.Fatal("service logs command missing -f/--follow or -n/--lines flags")
			}
		}
	}
	if !foundSvc {
		t.Fatal("logs subcommand not registered on serviceCmd")
	}
}

func TestTailLogFileLastNLines(t *testing.T) {
	dir := t.TempDir()

	t.Run("reads last N lines with trailing newline", func(t *testing.T) {
		p := filepath.Join(dir, "trailing.log")
		if err := os.WriteFile(p, []byte("line1\nline2\nline3\nline4\nline5\n"), 0644); err != nil {
			t.Fatal(err)
		}
		var out bytes.Buffer
		if err := tailLogFileFiltered(context.Background(), p, 2, false, logFilter{}, &out); err != nil {
			t.Fatalf("tailLogFileFiltered error: %v", err)
		}
		if got, want := out.String(), "line4\nline5\n"; got != want {
			t.Fatalf("got %q, want %q", got, want)
		}
	})

	t.Run("reads last N lines without trailing newline", func(t *testing.T) {
		p := filepath.Join(dir, "no_trailing.log")
		if err := os.WriteFile(p, []byte("line1\nline2\nline3"), 0644); err != nil {
			t.Fatal(err)
		}
		var out bytes.Buffer
		if err := tailLogFileFiltered(context.Background(), p, 2, false, logFilter{}, &out); err != nil {
			t.Fatalf("tailLogFileFiltered error: %v", err)
		}
		if got, want := out.String(), "line2\nline3"; got != want {
			t.Fatalf("got %q, want %q", got, want)
		}
	})

	t.Run("returns full file when N exceeds total lines", func(t *testing.T) {
		p := filepath.Join(dir, "short.log")
		content := "alpha\nbeta\n"
		if err := os.WriteFile(p, []byte(content), 0644); err != nil {
			t.Fatal(err)
		}
		var out bytes.Buffer
		if err := tailLogFileFiltered(context.Background(), p, 100, false, logFilter{}, &out); err != nil {
			t.Fatalf("tailLogFileFiltered error: %v", err)
		}
		if out.String() != content {
			t.Fatalf("got %q, want %q", out.String(), content)
		}
	})

	t.Run("handles empty file and zero lines", func(t *testing.T) {
		p := filepath.Join(dir, "empty.log")
		if err := os.WriteFile(p, nil, 0644); err != nil {
			t.Fatal(err)
		}
		var out bytes.Buffer
		if err := tailLogFileFiltered(context.Background(), p, 10, false, logFilter{}, &out); err != nil {
			t.Fatalf("tailLogFileFiltered error: %v", err)
		}
		if out.Len() != 0 {
			t.Fatalf("expected empty output, got %q", out.String())
		}

		p2 := filepath.Join(dir, "zero.log")
		if err := os.WriteFile(p2, []byte("a\nb\n"), 0644); err != nil {
			t.Fatal(err)
		}
		out.Reset()
		if err := tailLogFileFiltered(context.Background(), p2, 0, false, logFilter{}, &out); err != nil {
			t.Fatalf("tailLogFileFiltered error: %v", err)
		}
		if out.Len() != 0 {
			t.Fatalf("expected empty output for lines=0, got %q", out.String())
		}
	})

	t.Run("handles files larger than chunk size", func(t *testing.T) {
		p := filepath.Join(dir, "large.log")
		var sb strings.Builder
		for i := 1; i <= 2000; i++ {
			fmt.Fprintf(&sb, "entry-%04d %s\n", i, strings.Repeat("x", 40))
		}
		if err := os.WriteFile(p, []byte(sb.String()), 0644); err != nil {
			t.Fatal(err)
		}
		var out bytes.Buffer
		if err := tailLogFileFiltered(context.Background(), p, 3, false, logFilter{}, &out); err != nil {
			t.Fatalf("tailLogFileFiltered error: %v", err)
		}
		lines := strings.Split(strings.TrimSuffix(out.String(), "\n"), "\n")
		if len(lines) != 3 {
			t.Fatalf("expected 3 lines, got %d", len(lines))
		}
		if !strings.HasPrefix(lines[0], "entry-1998 ") || !strings.HasPrefix(lines[2], "entry-2000 ") {
			t.Fatalf("unexpected tailed lines: %v", lines)
		}
	})
}

func TestTailLogFileFollowAppends(t *testing.T) {
	resetLogSeams(t)
	followPollInterval = 10 * time.Millisecond

	p := filepath.Join(t.TempDir(), "follow.log")
	if err := os.WriteFile(p, []byte("line1\nline2\n"), 0644); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var out syncBuffer
	errCh := make(chan error, 1)
	go func() {
		errCh <- tailLogFileFiltered(ctx, p, 1, true, logFilter{}, &out)
	}()

	waitFor := func(substr string) {
		t.Helper()
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			if strings.Contains(out.String(), substr) {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
		t.Fatalf("timed out waiting for %q in output %q", substr, out.String())
	}

	waitFor("line2\n")
	if strings.Contains(out.String(), "line1") {
		t.Fatalf("expected only last 1 initial line, got %q", out.String())
	}

	f, err := os.OpenFile(p, os.O_APPEND|os.O_WRONLY, 0644)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString("line3\nline4\n"); err != nil {
		_ = f.Close()
		t.Fatal(err)
	}
	_ = f.Close()

	waitFor("line4\n")
	cancel()

	if err := <-errCh; err != nil {
		t.Fatalf("tailLogFileFiltered follow returned error on cancel: %v", err)
	}
	if got, want := out.String(), "line2\nline3\nline4\n"; got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestRunLogsResolutionAndFallbacks(t *testing.T) {
	t.Run("relative cfg.Log.File resolves against appDir", func(t *testing.T) {
		resetLogSeams(t)
		appDir := t.TempDir()
		relPath := filepath.Join("logs", "custom.log")
		fullPath := filepath.Join(appDir, relPath)
		if err := os.MkdirAll(filepath.Dir(fullPath), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(fullPath, []byte("a\nb\nc\n"), 0644); err != nil {
			t.Fatal(err)
		}

		loadAppConfigFn = func() (*config.Config, string, error) {
			return &config.Config{Log: config.LogConfig{File: relPath}}, appDir, nil
		}

		var out, errOut bytes.Buffer
		if err := runLogsWithFilter(context.Background(), &out, &errOut, 2, false, logFilter{}); err != nil {
			t.Fatalf("runLogsWithFilter error: %v", err)
		}
		if got, want := out.String(), "b\nc\n"; got != want {
			t.Fatalf("got %q, want %q", got, want)
		}
	})

	t.Run("linux empty logfile delegates to journalctl", func(t *testing.T) {
		resetLogSeams(t)
		appDir := t.TempDir()
		loadAppConfigFn = func() (*config.Config, string, error) {
			return &config.Config{}, appDir, nil
		}
		cliGOOS = func() string { return "linux" }

		var gotLines int
		var gotFollow bool
		runJournalctlFn = func(ctx context.Context, lines int, follow bool, out, errOut io.Writer) error {
			gotLines = lines
			gotFollow = follow
			_, _ = io.WriteString(out, "journal line\n")
			return nil
		}

		var out, errOut bytes.Buffer
		if err := runLogsWithFilter(context.Background(), &out, &errOut, 50, true, logFilter{}); err != nil {
			t.Fatalf("runLogsWithFilter error: %v", err)
		}
		if gotLines != 50 || !gotFollow {
			t.Fatalf("journalctl called with lines=%d follow=%v, want 50, true", gotLines, gotFollow)
		}
		if out.String() != "journal line\n" {
			t.Fatalf("got %q, want journal line", out.String())
		}
	})

	t.Run("darwin empty logfile reads DefaultServiceLogPath", func(t *testing.T) {
		resetLogSeams(t)
		appDir := t.TempDir()
		svcLog := filepath.Join(t.TempDir(), "snirect.log")
		if err := os.WriteFile(svcLog, []byte("svc1\nsvc2\n"), 0644); err != nil {
			t.Fatal(err)
		}

		loadAppConfigFn = func() (*config.Config, string, error) {
			return &config.Config{}, appDir, nil
		}
		cliGOOS = func() string { return "darwin" }
		defaultServiceLogPathFn = func() (string, error) { return svcLog, nil }

		var out, errOut bytes.Buffer
		if err := runLogsWithFilter(context.Background(), &out, &errOut, 1, false, logFilter{}); err != nil {
			t.Fatalf("runLogsWithFilter error: %v", err)
		}
		if got, want := out.String(), "svc2\n"; got != want {
			t.Fatalf("got %q, want %q", got, want)
		}
	})

	t.Run("missing default service log returns clear hint", func(t *testing.T) {
		resetLogSeams(t)
		appDir := t.TempDir()
		missing := filepath.Join(t.TempDir(), "does-not-exist.log")

		loadAppConfigFn = func() (*config.Config, string, error) {
			return &config.Config{}, appDir, nil
		}
		cliGOOS = func() string { return "windows" }
		defaultServiceLogPathFn = func() (string, error) { return missing, nil }

		var out, errOut bytes.Buffer
		err := runLogsWithFilter(context.Background(), &out, &errOut, 100, false, logFilter{})
		if err == nil {
			t.Fatal("expected error for missing service log file")
		}
		for _, want := range []string{"snirect service install", "logfile"} {
			if !strings.Contains(err.Error(), want) {
				t.Fatalf("error missing %q: %v", want, err)
			}
		}
	})
}

func TestLogHintAndStatusQuickCommands(t *testing.T) {
	t.Run("relative logfile resolves against appDir", func(t *testing.T) {
		resetLogSeams(t)
		appDir := filepath.Join(t.TempDir(), "snirect")
		got := logHint("proxy.log", appDir)
		want := fmt.Sprintf("snirect logs -f  (%s)", filepath.Join(appDir, "proxy.log"))
		if got != want {
			t.Fatalf("logHint = %q, want %q", got, want)
		}
	})

	t.Run("empty logfile on linux shows snirect logs -f and journalctl", func(t *testing.T) {
		resetLogSeams(t)
		cliGOOS = func() string { return "linux" }
		got := logHint("", "/tmp/app")
		if !strings.Contains(got, "snirect logs -f") || !strings.Contains(got, "journalctl --user -u snirect") {
			t.Fatalf("unexpected linux logHint: %q", got)
		}
	})

	t.Run("empty logfile on darwin shows snirect logs -f and default path", func(t *testing.T) {
		resetLogSeams(t)
		cliGOOS = func() string { return "darwin" }
		defaultServiceLogPathFn = func() (string, error) { return "/Users/test/Library/Logs/snirect/snirect.log", nil }
		got := logHint("", "/tmp/app")
		want := "snirect logs -f  (/Users/test/Library/Logs/snirect/snirect.log)"
		if got != want {
			t.Fatalf("logHint = %q, want %q", got, want)
		}
	})

	t.Run("renderStatusTo displays snirect logs -f in Quick Commands", func(t *testing.T) {
		resetLogSeams(t)
		appDir := filepath.Join(t.TempDir(), "snirect")
		var out bytes.Buffer
		renderStatusTo(&out, statusView{
			appDir:  appDir,
			logFile: "snirect.log",
		})
		rendered := out.String()
		want := fmt.Sprintf("Logs:            snirect logs -f  (%s)", filepath.Join(appDir, "snirect.log"))
		if !strings.Contains(rendered, want) {
			t.Fatalf("status output missing %q:\n%s", want, rendered)
		}
	})
}

func TestLogsCommandFilterFlagsRegistered(t *testing.T) {
	checkFlags := func(name string, cmds []*cobra.Command) {
		t.Helper()
		for _, c := range cmds {
			if c.Name() != "logs" {
				continue
			}
			for _, flag := range []string{"level", "grep", "since"} {
				if c.Flags().Lookup(flag) == nil {
					t.Fatalf("%s logs command missing --%s flag", name, flag)
				}
			}
			return
		}
		t.Fatalf("%s missing logs command", name)
	}
	checkFlags("root", rootCmd.Commands())
	checkFlags("service", serviceCmd.Commands())
}

func TestParseLogFilterAndMatching(t *testing.T) {
	now := time.Date(2026, 12, 23, 20, 0, 0, 0, time.UTC)

	t.Run("rejects invalid flags", func(t *testing.T) {
		if _, err := parseLogFilter("verbose", "", "", now); err == nil {
			t.Fatal("expected error for invalid --level")
		}
		if _, err := parseLogFilter("", "", "not-a-time", now); err == nil {
			t.Fatal("expected error for invalid --since")
		}
		if _, err := parseLogFilter("", "", "-5m", now); err == nil {
			t.Fatal("expected error for negative --since duration")
		}
	})

	t.Run("parses slog text and ANSI console formats", func(t *testing.T) {
		f, err := parseLogFilter("warn", "github.com", "15m", now)
		if err != nil {
			t.Fatalf("parseLogFilter: %v", err)
		}

		slogMatch := `time="2026/12/23 19:50:00" level=WARN side=upstream host=github.com msg="cert rejected"`
		slogOld := `time="2026/12/23 19:30:00" level=ERROR side=upstream host=github.com msg="too old"`
		slogLowLvl := `time="2026/12/23 19:55:00" level=INFO side=upstream host=github.com msg="too low"`
		consoleANSI := "\x1b[90m[19:52:00]\x1b[0m [\x1b[31mERROR\x1b[0m] [\x1b[36mupstream\x1b[0m] \x1b[34mgithub.com\x1b[0m dial failed"
		noTimestamp := "[WARN] github.com unparseable timestamp"

		if !f.match(slogMatch) {
			t.Fatalf("expected slogMatch to match")
		}
		if f.match(slogOld) {
			t.Fatalf("expected slogOld to be filtered out by --since")
		}
		if f.match(slogLowLvl) {
			t.Fatalf("expected slogLowLvl to be filtered out by --level")
		}
		if !f.match(consoleANSI) {
			t.Fatalf("expected ANSI console line to match")
		}
		if f.match(noTimestamp) {
			t.Fatalf("expected line without timestamp to be filtered out when --since is set")
		}
	})

	t.Run("keeps lines without parseable timestamps when --since is omitted", func(t *testing.T) {
		f, err := parseLogFilter("", "panic", "", now)
		if err != nil {
			t.Fatalf("parseLogFilter: %v", err)
		}
		if !f.match("runtime error: panic without timestamp") {
			t.Fatal("expected unparseable timestamp line to be kept when --since is omitted")
		}
	})

	t.Run("accepts RFC3339 --since timestamp", func(t *testing.T) {
		f, err := parseLogFilter("", "", "2026-12-23T19:45:00Z", now)
		if err != nil {
			t.Fatalf("parseLogFilter RFC3339: %v", err)
		}
		if !f.match(`time="2026/12/23 19:45:00" level=INFO msg="exact boundary"`) {
			t.Fatal("expected exact boundary timestamp to match")
		}
		if f.match(`time="2026/12/23 19:44:59" level=INFO msg="before boundary"`) {
			t.Fatal("expected line before RFC3339 boundary to be excluded")
		}
	})
}

func TestTailLogFileFiltered_TailAndFollow(t *testing.T) {
	resetLogSeams(t)
	followPollInterval = 10 * time.Millisecond
	now := time.Date(2026, 12, 23, 20, 0, 0, 0, time.UTC)

	filter, err := parseLogFilter("warn", "github.com", "15m", now)
	if err != nil {
		t.Fatalf("parseLogFilter: %v", err)
	}

	p := filepath.Join(t.TempDir(), "filtered.log")
	initial := strings.Join([]string{
		`time="2026/12/23 19:30:00" level=ERROR host=github.com msg="old-error"`,
		`time="2026/12/23 19:46:00" level=WARN host=github.com msg="match-1"`,
		`time="2026/12/23 19:47:00" level=INFO host=github.com msg="info-skip"`,
		`time="2026/12/23 19:48:00" level=ERROR host=example.com msg="host-skip"`,
		`time="2026/12/23 19:49:00" level=ERROR host=github.com msg="match-2"`,
		`time="2026/12/23 19:50:00" level=DEBUG host=github.com msg="debug-skip"`,
		"",
	}, "\n")
	if err := os.WriteFile(p, []byte(initial), 0644); err != nil {
		t.Fatal(err)
	}

	t.Run("tail returns last N matching lines", func(t *testing.T) {
		var out bytes.Buffer
		if err := tailLogFileFiltered(context.Background(), p, 1, false, filter, &out); err != nil {
			t.Fatalf("tailLogFileFiltered: %v", err)
		}
		want := `time="2026/12/23 19:49:00" level=ERROR host=github.com msg="match-2"` + "\n"
		if out.String() != want {
			t.Fatalf("got %q, want %q", out.String(), want)
		}
	})

	t.Run("follow filters newly appended lines", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		var out syncBuffer
		errCh := make(chan error, 1)
		go func() {
			errCh <- tailLogFileFiltered(ctx, p, 1, true, filter, &out)
		}()

		waitFor := func(substr string) {
			t.Helper()
			deadline := time.Now().Add(2 * time.Second)
			for time.Now().Before(deadline) {
				if strings.Contains(out.String(), substr) {
					return
				}
				time.Sleep(10 * time.Millisecond)
			}
			t.Fatalf("timed out waiting for %q in %q", substr, out.String())
		}

		waitFor("match-2")

		f, err := os.OpenFile(p, os.O_APPEND|os.O_WRONLY, 0644)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = f.WriteString(`time="2026/12/23 19:51:00" level=INFO host=github.com msg="follow-info-skip"` + "\n")
		_, _ = f.WriteString("\x1b[90m[19:52:00]\x1b[0m [\x1b[33mWARN\x1b[0m] github.com follow-match-3\n")
		_ = f.Close()

		waitFor("follow-match-3")
		cancel()

		if err := <-errCh; err != nil {
			t.Fatalf("follow error: %v", err)
		}
		got := out.String()
		if strings.Contains(got, "follow-info-skip") || strings.Contains(got, "match-1") {
			t.Fatalf("unexpected filtered-out lines in output:\n%s", got)
		}
	})

	t.Run("chunk boundary lines and straddling lines", func(t *testing.T) {
		boundaryFile := filepath.Join(t.TempDir(), "boundary.log")
		// Build a file where one matching line ends exactly at a 32 KiB boundary
		// from EOF and another matching line straddles a 32 KiB boundary.
		var sb strings.Builder
		prefixLine := `time="2026/12/23 19:46:00" level=INFO host=example.com msg="` + strings.Repeat("a", 80) + `"` + "\n"
		for sb.Len() < logReadChunkSize-50 {
			sb.WriteString(prefixLine)
		}
		// This matching line straddles the first 32 KiB offset.
		straddleMatch := `time="2026/12/23 19:47:00" level=WARN host=github.com msg="straddle-` + strings.Repeat("s", 120) + `"` + "\n"
		sb.WriteString(straddleMatch)

		// Pad so the next matching line ends exactly logReadChunkSize bytes before EOF.
		exactBoundaryMatch := `time="2026/12/23 19:48:00" level=ERROR host=github.com msg="exact-boundary"` + "\n"
		sb.WriteString(exactBoundaryMatch)

		// Write exactly logReadChunkSize bytes of non-matching trailing data + 1 trailing match.
		trailingMatch := `time="2026/12/23 19:49:00" level=ERROR host=github.com msg="tail-match"` + "\n"
		padNeeded := logReadChunkSize - len(trailingMatch)
		padLine := `time="2026/12/23 19:48:30" level=INFO host=example.com msg="` + strings.Repeat("p", 60) + `"` + "\n"
		for padNeeded > len(padLine) {
			sb.WriteString(padLine)
			padNeeded -= len(padLine)
		}
		if padNeeded > 0 {
			// Emit a final non-matching padding line of exact length padNeeded.
			header := `time="2026/12/23 19:48:30" level=INFO host=example.com msg="`
			footer := "\"\n"
			if padNeeded > len(header)+len(footer) {
				sb.WriteString(header)
				sb.WriteString(strings.Repeat("z", padNeeded-len(header)-len(footer)))
				sb.WriteString(footer)
			} else {
				sb.WriteString(strings.Repeat("z", padNeeded-1))
				sb.WriteByte('\n')
			}
		}
		sb.WriteString(trailingMatch)

		if err := os.WriteFile(boundaryFile, []byte(sb.String()), 0644); err != nil {
			t.Fatal(err)
		}

		var out bytes.Buffer
		if err := tailLogFileFiltered(context.Background(), boundaryFile, 3, false, filter, &out); err != nil {
			t.Fatalf("tailLogFileFiltered: %v", err)
		}
		want := straddleMatch + exactBoundaryMatch + trailingMatch
		if out.String() != want {
			t.Fatalf("boundary output mismatch:\ngot len=%d\nwant len=%d", out.Len(), len(want))
		}
	})

	t.Run("lines exceeding 32 KiB chunk size", func(t *testing.T) {
		longFile := filepath.Join(t.TempDir(), "longline.log")
		line1 := `time="2026/12/23 19:46:00" level=WARN host=github.com msg="before-long"` + "\n"
		hugeMatch := `time="2026/12/23 19:47:00" level=ERROR host=github.com msg="` + strings.Repeat("L", 2*logReadChunkSize+1234) + `"` + "\n"
		hugeSkip := `time="2026/12/23 19:48:00" level=INFO host=example.com msg="` + strings.Repeat("I", logReadChunkSize+500) + `"` + "\n"
		line2 := `time="2026/12/23 19:49:00" level=ERROR host=github.com msg="after-long"` + "\n"

		if err := os.WriteFile(longFile, []byte(line1+hugeMatch+hugeSkip+line2), 0644); err != nil {
			t.Fatal(err)
		}

		var out bytes.Buffer
		if err := tailLogFileFiltered(context.Background(), longFile, 3, false, filter, &out); err != nil {
			t.Fatalf("tailLogFileFiltered: %v", err)
		}
		want := line1 + hugeMatch + line2
		if out.String() != want {
			t.Fatalf("long line mismatch: got len=%d, want len=%d", out.Len(), len(want))
		}
	})

	t.Run("missing trailing newline preserved", func(t *testing.T) {
		noNLFile := filepath.Join(t.TempDir(), "no_nl.log")
		line1 := `time="2026/12/23 19:46:00" level=WARN host=github.com msg="first"` + "\n"
		line2 := `time="2026/12/23 19:47:00" level=INFO host=github.com msg="skip"` + "\n"
		line3 := `time="2026/12/23 19:48:00" level=ERROR host=github.com msg="no-trailing-nl"`
		if err := os.WriteFile(noNLFile, []byte(line1+line2+line3), 0644); err != nil {
			t.Fatal(err)
		}

		var out bytes.Buffer
		if err := tailLogFileFiltered(context.Background(), noNLFile, 2, false, filter, &out); err != nil {
			t.Fatalf("tailLogFileFiltered: %v", err)
		}
		if got, want := out.String(), line1+line3; got != want {
			t.Fatalf("got %q, want %q", got, want)
		}

		// Non-matching final line without trailing newline.
		nonMatchNoNL := filepath.Join(t.TempDir(), "non_match_no_nl.log")
		if err := os.WriteFile(nonMatchNoNL, []byte(line1+`time="2026/12/23 19:49:00" level=INFO host=example.com msg="tail-skip"`), 0644); err != nil {
			t.Fatal(err)
		}
		out.Reset()
		if err := tailLogFileFiltered(context.Background(), nonMatchNoNL, 2, false, filter, &out); err != nil {
			t.Fatalf("tailLogFileFiltered: %v", err)
		}
		if got, want := out.String(), line1; got != want {
			t.Fatalf("got %q, want %q", got, want)
		}
	})

	t.Run("fewer than N matches and zero matches", func(t *testing.T) {
		var out bytes.Buffer
		if err := tailLogFileFiltered(context.Background(), p, 50, false, filter, &out); err != nil {
			t.Fatalf("tailLogFileFiltered: %v", err)
		}
		got := out.String()
		if !strings.Contains(got, "match-1") || !strings.Contains(got, "match-2") {
			t.Fatalf("expected all matching lines, got %q", got)
		}
		if strings.Index(got, "match-1") > strings.Index(got, "match-2") {
			t.Fatalf("expected chronological order, got %q", got)
		}

		noMatchFilter, err := parseLogFilter("error", "nonexistent-host.invalid", "", now)
		if err != nil {
			t.Fatalf("parseLogFilter: %v", err)
		}
		out.Reset()
		if err := tailLogFileFiltered(context.Background(), p, 10, false, noMatchFilter, &out); err != nil {
			t.Fatalf("tailLogFileFiltered: %v", err)
		}
		if out.Len() != 0 {
			t.Fatalf("expected empty output for zero matches, got %q", out.String())
		}
	})

	t.Run("does not stop early on non-monotonic since timestamps", func(t *testing.T) {
		nonMonoFile := filepath.Join(t.TempDir(), "non_mono.log")
		content := strings.Join([]string{
			`time="2026/12/23 19:50:00" level=ERROR host=github.com msg="recent-before-old"`,
			`time="2026/12/23 19:10:00" level=ERROR host=github.com msg="old-out-of-order"`,
			`unparseable line without timestamp`,
			"\x1b[90m[19:55:00]\x1b[0m [\x1b[33mWARN\x1b[0m] github.com console-recent",
			"",
		}, "\n")
		if err := os.WriteFile(nonMonoFile, []byte(content), 0644); err != nil {
			t.Fatal(err)
		}

		var out bytes.Buffer
		if err := tailLogFileFiltered(context.Background(), nonMonoFile, 5, false, filter, &out); err != nil {
			t.Fatalf("tailLogFileFiltered: %v", err)
		}
		got := out.String()
		if !strings.Contains(got, "recent-before-old") || !strings.Contains(got, "console-recent") {
			t.Fatalf("expected both recent lines despite intervening old line, got %q", got)
		}
		if strings.Contains(got, "old-out-of-order") {
			t.Fatalf("unexpected old line in output: %q", got)
		}
	})

	t.Run("follow handles partial lines, multi-chunk burst, and truncation", func(t *testing.T) {
		fp := filepath.Join(t.TempDir(), "follow_bounded.log")
		if err := os.WriteFile(fp, []byte(`time="2026/12/23 19:50:00" level=WARN host=github.com msg="follow-init"`+"\n"), 0644); err != nil {
			t.Fatal(err)
		}

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		var out syncBuffer
		errCh := make(chan error, 1)
		go func() {
			errCh <- tailLogFileFiltered(ctx, fp, 10, true, filter, &out)
		}()

		waitFor := func(substr string) {
			t.Helper()
			deadline := time.Now().Add(2 * time.Second)
			for time.Now().Before(deadline) {
				if strings.Contains(out.String(), substr) {
					return
				}
				time.Sleep(10 * time.Millisecond)
			}
			t.Fatalf("timed out waiting for %q in %q", substr, out.String())
		}

		waitFor("follow-init")

		// 1. Write a partial line, wait a poll tick, then complete it.
		f, err := os.OpenFile(fp, os.O_APPEND|os.O_WRONLY, 0644)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = f.WriteString(`time="2026/12/23 19:51:00" level=WARN host=github.com `)
		_ = f.Close()
		time.Sleep(30 * time.Millisecond)

		f, err = os.OpenFile(fp, os.O_APPEND|os.O_WRONLY, 0644)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = f.WriteString(`msg="split-line"` + "\n")
		// 2. Append a > 32 KiB burst ending with a matching line.
		var burst strings.Builder
		skipLine := `time="2026/12/23 19:51:10" level=INFO host=example.com msg="` + strings.Repeat("b", 120) + `"` + "\n"
		for burst.Len() < logReadChunkSize+4096 {
			burst.WriteString(skipLine)
		}
		burst.WriteString(`time="2026/12/23 19:52:00" level=ERROR host=github.com msg="after-burst"` + "\n")
		// Leave an incomplete trailing fragment before truncation.
		burst.WriteString(`stale-partial-prefix-`)
		_, _ = f.WriteString(burst.String())
		_ = f.Close()

		waitFor("split-line")
		waitFor("after-burst")

		// 3. Truncate file and write a fresh matching line; stale partial prefix must be discarded.
		if err := os.Truncate(fp, 0); err != nil {
			t.Fatal(err)
		}
		f, err = os.OpenFile(fp, os.O_WRONLY, 0644)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = f.WriteString(`time="2026/12/23 19:53:00" level=ERROR host=github.com msg="after-truncate"` + "\n")
		_ = f.Close()

		waitFor("after-truncate")
		cancel()

		if err := <-errCh; err != nil {
			t.Fatalf("follow error: %v", err)
		}
		got := out.String()
		if strings.Contains(got, "stale-partial-prefix-") {
			t.Fatalf("stale partial line leaked across truncation:\n%s", got)
		}
	})
}

func BenchmarkTailLogFile100kLines(b *testing.B) {
	const totalLines = 100_000
	now := time.Date(2026, 12, 23, 20, 0, 0, 0, time.UTC)
	start := now.Add(-100_000 * time.Second)

	path := filepath.Join(b.TempDir(), "bench100k.log")
	var sb strings.Builder
	sb.Grow(totalLines * 115)
	for i := 0; i < totalLines; i++ {
		ts := start.Add(time.Duration(i) * time.Second).Format("2006/01/02 15:04:05")
		level := "INFO"
		if i%10 == 0 {
			level = "WARN"
		} else if i%25 == 0 {
			level = "ERROR"
		}
		host := "example.com"
		if i%5 == 0 {
			host = "github.com"
		}
		fmt.Fprintf(&sb, "time=%q level=%s side=upstream host=%s msg=\"request processed idx=%06d payload=snirect\"\n", ts, level, host, i)
	}
	if err := os.WriteFile(path, []byte(sb.String()), 0644); err != nil {
		b.Fatal(err)
	}

	levelFilter, err := parseLogFilter("warn", "", "", now)
	if err != nil {
		b.Fatal(err)
	}
	grepFilter, err := parseLogFilter("", "github.com", "", now)
	if err != nil {
		b.Fatal(err)
	}
	sinceFilter, err := parseLogFilter("", "", "15m", now)
	if err != nil {
		b.Fatal(err)
	}
	combinedFilter, err := parseLogFilter("warn", "github.com", "15m", now)
	if err != nil {
		b.Fatal(err)
	}

	cases := []struct {
		name   string
		filter logFilter
	}{
		{name: "unfiltered", filter: logFilter{}},
		{name: "level", filter: levelFilter},
		{name: "grep", filter: grepFilter},
		{name: "since", filter: sinceFilter},
		{name: "combined", filter: combinedFilter},
	}

	for _, tc := range cases {
		b.Run(tc.name, func(b *testing.B) {
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if err := tailLogFileFiltered(context.Background(), path, 100, false, tc.filter, io.Discard); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func TestJournalctlArgsAndStreamFilter(t *testing.T) {
	now := time.Date(2026, 12, 23, 20, 0, 0, 0, time.UTC)
	filter, err := parseLogFilter("warn", "github.com", "15m", now)
	if err != nil {
		t.Fatalf("parseLogFilter: %v", err)
	}

	args := buildJournalctlArgs(50, true, filter)
	joined := strings.Join(args, " ")
	for _, want := range []string{"-n 50", "-f", "--since 2026-12-23 19:45:00 UTC"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("journalctl args %q missing %q", joined, want)
		}
	}

	stream := strings.Join([]string{
		"Dec 23 19:50:00 host snirect[1]: \x1b[90m[19:50:00]\x1b[0m [\x1b[32mINFO\x1b[0m] github.com ok",
		"Dec 23 19:51:00 host snirect[1]: \x1b[90m[19:51:00]\x1b[0m [\x1b[33mWARN\x1b[0m] github.com retry",
		"Dec 23 19:52:00 host snirect[1]: \x1b[90m[19:52:00]\x1b[0m [\x1b[31mERROR\x1b[0m] other.com fail",
		"",
	}, "\n")
	var out bytes.Buffer
	stdoutFilter := logFilter{hasLevel: filter.hasLevel, minLevel: filter.minLevel, grepLower: filter.grepLower, now: now}
	if err := filterLogStream(strings.NewReader(stream), &out, stdoutFilter); err != nil {
		t.Fatalf("filterLogStream: %v", err)
	}
	if !strings.Contains(out.String(), "github.com retry") {
		t.Fatalf("expected matching warn line in output, got %q", out.String())
	}
	if strings.Contains(out.String(), "github.com ok") || strings.Contains(out.String(), "other.com fail") {
		t.Fatalf("unexpected non-matching lines in output: %q", out.String())
	}

	t.Run("linux delegates filtered logs to runJournalctlFilteredFn", func(t *testing.T) {
		resetLogSeams(t)
		loadAppConfigFn = func() (*config.Config, string, error) {
			return &config.Config{}, t.TempDir(), nil
		}
		cliGOOS = func() string { return "linux" }

		var gotFilter logFilter
		runJournalctlFilteredFn = func(ctx context.Context, lines int, follow bool, f logFilter, out, errOut io.Writer) error {
			gotFilter = f
			_, _ = io.WriteString(out, "filtered journal\n")
			return nil
		}

		var outBuf, errBuf bytes.Buffer
		if err := runLogsWithFilter(context.Background(), &outBuf, &errBuf, 20, false, filter); err != nil {
			t.Fatalf("runLogsWithFilter: %v", err)
		}
		if !gotFilter.hasLevel || !gotFilter.hasSince || gotFilter.grepLower != "github.com" {
			t.Fatalf("unexpected filter forwarded to journalctl: %+v", gotFilter)
		}
	})
}

func TestRunLogsWithFilter_BrokenConfigReturnsError(t *testing.T) {
	resetLogSeams(t)
	origConfigFile := configFile
	t.Cleanup(func() { configFile = origConfigFile })
	configFile = ""

	for _, tc := range []struct {
		name        string
		content     string
		wantErrPart string
	}{
		{
			name:        "malformed TOML",
			content:     "broken = [toml\n",
			wantErrPart: "toml",
		},
		{
			name:        "validation error",
			content:     "[server]\nport = 99999\n",
			wantErrPart: "server.port",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			appDir := filepath.Join(t.TempDir(), "snirect")
			config.SetAppDataDirForTest(t, appDir)
			if err := os.MkdirAll(appDir, 0o700); err != nil {
				t.Fatalf("mkdir: %v", err)
			}
			if err := os.WriteFile(filepath.Join(appDir, "config.toml"), []byte(tc.content), 0o600); err != nil {
				t.Fatalf("write config.toml: %v", err)
			}

			var outBuf, errBuf bytes.Buffer
			err := runLogsWithFilter(context.Background(), &outBuf, &errBuf, 20, false, logFilter{})
			if err == nil {
				t.Fatalf("runLogsWithFilter() error = nil, want error containing %q", tc.wantErrPart)
			}
			if !strings.Contains(err.Error(), tc.wantErrPart) {
				t.Fatalf("runLogsWithFilter() error = %q, want substring %q", err.Error(), tc.wantErrPart)
			}
		})
	}
}
