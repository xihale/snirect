package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"strconv"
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
	followPollInterval      = 200 * time.Millisecond
)

var (
	logsCmd        = newLogsCommand()
	serviceLogsCmd = newLogsCommand()
)

func newLogsCommand() *cobra.Command {
	var (
		follow bool
		lines  int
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
			return runLogs(ctx, cmd.OutOrStdout(), cmd.ErrOrStderr(), lines, follow)
		},
	}

	cmd.Flags().BoolVarP(&follow, "follow", "f", false, "Follow log output")
	cmd.Flags().IntVarP(&lines, "lines", "n", 100, "Number of lines to show from the end of the logs")

	return cmd
}

func runLogs(ctx context.Context, out, errOut io.Writer, lines int, follow bool) error {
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
		if err := tailLogFile(ctx, prof.logSource.path, lines, follow, out); err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return fmt.Errorf("log file %s does not exist yet; start snirect (or run 'snirect service install') or update 'logfile' in config.toml", prof.logSource.path)
			}
			return err
		}
		return nil
	case logSourceJournalctl:
		return runJournalctlFn(ctx, lines, follow, out, errOut)
	case logSourceServiceLog:
		if err := tailLogFile(ctx, prof.logSource.path, lines, follow, out); err != nil {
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
	journalctlPath, err := exec.LookPath("journalctl")
	if err != nil {
		return fmt.Errorf("journalctl is not available; run 'snirect service install' on a systemd system or set 'logfile' in config.toml: %w", err)
	}

	args := []string{"--user", "-u", service.ServiceName, "-n", strconv.Itoa(lines)}
	if follow {
		args = append(args, "-f")
	}

	c := exec.CommandContext(ctx, journalctlPath, args...)
	c.Stdout = out
	c.Stderr = errOut
	if err := c.Run(); err != nil {
		if ctx.Err() != nil {
			return nil
		}
		return fmt.Errorf("journalctl failed: %w (ensure the service is installed with 'snirect service install' or set 'logfile' in config.toml)", err)
	}
	return nil
}

func tailLogFile(ctx context.Context, path string, lines int, follow bool, out io.Writer) error {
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

	if !follow {
		return nil
	}

	ticker := time.NewTicker(followPollInterval)
	defer ticker.Stop()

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
				}
			} else if openStatErr == nil && openInfo.Size() < offset {
				if _, err := f.Seek(0, io.SeekStart); err != nil {
					return err
				}
				offset = 0
			}

			n, err := io.Copy(out, f)
			offset += n
			if err != nil {
				return err
			}
		}
	}
}

func findTailStartOffset(f *os.File, size int64, lines int) (int64, error) {
	if lines <= 0 || size <= 0 {
		return size, nil
	}

	const chunkSize int64 = 32 * 1024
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
