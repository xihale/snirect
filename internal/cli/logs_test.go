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
	origPoll := followPollInterval

	t.Cleanup(func() {
		defaultServiceLogPathFn = origDefaultPath
		runJournalctlFn = origJournalctl
		followPollInterval = origPoll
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
		if err := tailLogFile(context.Background(), p, 2, false, &out); err != nil {
			t.Fatalf("tailLogFile error: %v", err)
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
		if err := tailLogFile(context.Background(), p, 2, false, &out); err != nil {
			t.Fatalf("tailLogFile error: %v", err)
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
		if err := tailLogFile(context.Background(), p, 100, false, &out); err != nil {
			t.Fatalf("tailLogFile error: %v", err)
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
		if err := tailLogFile(context.Background(), p, 10, false, &out); err != nil {
			t.Fatalf("tailLogFile error: %v", err)
		}
		if out.Len() != 0 {
			t.Fatalf("expected empty output, got %q", out.String())
		}

		p2 := filepath.Join(dir, "zero.log")
		if err := os.WriteFile(p2, []byte("a\nb\n"), 0644); err != nil {
			t.Fatal(err)
		}
		out.Reset()
		if err := tailLogFile(context.Background(), p2, 0, false, &out); err != nil {
			t.Fatalf("tailLogFile error: %v", err)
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
		if err := tailLogFile(context.Background(), p, 3, false, &out); err != nil {
			t.Fatalf("tailLogFile error: %v", err)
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
		errCh <- tailLogFile(ctx, p, 1, true, &out)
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
		t.Fatalf("tailLogFile follow returned error on cancel: %v", err)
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
		if err := runLogs(context.Background(), &out, &errOut, 2, false); err != nil {
			t.Fatalf("runLogs error: %v", err)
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
		if err := runLogs(context.Background(), &out, &errOut, 50, true); err != nil {
			t.Fatalf("runLogs error: %v", err)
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
		if err := runLogs(context.Background(), &out, &errOut, 1, false); err != nil {
			t.Fatalf("runLogs error: %v", err)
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
		err := runLogs(context.Background(), &out, &errOut, 100, false)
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
