package cli

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/xihale/snirect/internal/config"
	"github.com/xihale/snirect/internal/diag"
	"github.com/xihale/snirect/internal/rules"
)

type cliLogSourceKind string

const (
	logSourceNone       cliLogSourceKind = ""
	logSourceFile       cliLogSourceKind = "file"
	logSourceServiceLog cliLogSourceKind = "service_file"
	logSourceJournalctl cliLogSourceKind = "journalctl"

	doctorJournalctlTimeout = 3 * time.Second
	doctorJournalctlMaxSize = 1 << 20 // 1 MiB cap for bounded journalctl capture
)

type cliLogSource struct {
	kind cliLogSourceKind
	path string
}

type runtimeLoadOptions struct {
	loadRules      bool
	resolveLogs    bool
	readOnlyConfig bool
}

type cliRuntimeProfile struct {
	cfg        *config.Config
	rawCfg     *config.Config
	appDir     string
	configPath string
	configErr  error
	rules      *rules.Rules
	rulesErr   error
	ruleMeta   *diag.RuleLayerSummary
	logSource  cliLogSource
	logSrcErr  error
}

// loadCLIRuntime loads config.toml (via loadAppConfigFn, or read-only via
// getAppDataDirFn + loadConfigFn when readOnlyConfig is true), optionally
// composes active layered rules (via loadActiveRules), and optionally resolves
// the effective log source (config.ResolveLogFile + platform service defaults).
func loadCLIRuntime(errOut io.Writer, opts runtimeLoadOptions) *cliRuntimeProfile {
	prof := &cliRuntimeProfile{}

	if opts.readOnlyConfig {
		appDir, err := getAppDataDirFn()
		if err != nil {
			appDir = "unknown"
		}
		cfgPath := resolveConfigPath(appDir)
		cfg, cfgErr := loadConfigFn(cfgPath)
		prof.appDir = appDir
		prof.configPath = cfgPath
		prof.rawCfg = cfg
		prof.configErr = cfgErr
		if cfgErr == nil && cfg != nil {
			prof.cfg = cfg
		} else {
			cfgCopy := config.PreparsedDefaultConfig
			prof.cfg = &cfgCopy
		}
	} else {
		cfg, appDir, err := loadAppConfigFn()
		prof.appDir = appDir
		prof.configPath = resolveConfigPath(appDir)
		prof.rawCfg = cfg
		if err != nil {
			prof.configErr = err
		}
		if cfg == nil {
			cfgCopy := config.PreparsedDefaultConfig
			cfg = &cfgCopy
		}
		prof.cfg = cfg
	}

	if opts.loadRules {
		if prof.configErr != nil {
			r, fbErr := rules.LoadRules()
			if fbErr != nil {
				r = rules.NewRules()
				prof.rulesErr = fbErr
			}
			prof.rules = r
			if errOut != nil {
				fmt.Fprintf(errOut, "WARNING: failed to load config, using built-in rules: %v\n", prof.configErr)
			}
		} else {
			r, rErr := loadActiveRules(prof.cfg, prof.appDir)
			prof.rules = r
			prof.rulesErr = rErr
			if rErr != nil && errOut != nil {
				fmt.Fprintf(errOut, "WARNING: failed to load layered rules, falling back to built-in rules: %v\n", rErr)
			}
		}
		prof.ruleMeta = buildRuleLayerSummary(prof.cfg, prof.appDir, prof.rules, prof.rulesErr)
	}

	if opts.resolveLogs {
		prof.logSource, prof.logSrcErr = resolveCLILogSource(prof.cfg, prof.appDir)
	}

	return prof
}

// resolveCLILogSource resolves the active log source consistently for both
// `snirect logs` and `snirect doctor`.
func resolveCLILogSource(cfg *config.Config, appDir string) (cliLogSource, error) {
	if resolved := config.ResolveLogFile(cfg, appDir); resolved != "" {
		return cliLogSource{kind: logSourceFile, path: resolved}, nil
	}

	switch cliGOOS() {
	case "linux":
		return cliLogSource{kind: logSourceJournalctl}, nil
	case "darwin", "windows":
		defaultPath, err := defaultServiceLogPathFn()
		if err != nil {
			return cliLogSource{}, err
		}
		if strings.TrimSpace(defaultPath) == "" {
			return cliLogSource{}, nil
		}
		return cliLogSource{kind: logSourceServiceLog, path: defaultPath}, nil
	default:
		return cliLogSource{}, nil
	}
}

func buildRuleLayerSummary(cfg *config.Config, appDir string, r *rules.Rules, rulesErr error) *diag.RuleLayerSummary {
	summary := &diag.RuleLayerSummary{}
	if cfg != nil {
		summary.CustomFileConfigured = strings.TrimSpace(cfg.Rules.CustomFile) != ""
		cachePath := resolveRulePath(appDir, cfg.Rules.CacheFile, defaultUpstreamCacheFile)
		if cachePath == "" {
			summary.CacheFileStatus = "disabled"
		} else if _, err := os.Stat(cachePath); err == nil {
			if rulesErr != nil {
				summary.CacheFileStatus = "error"
			} else {
				summary.CacheFileStatus = "present"
			}
		} else if errors.Is(err, os.ErrNotExist) {
			summary.CacheFileStatus = "missing"
		} else {
			summary.CacheFileStatus = "unavailable"
		}
	}

	if r != nil {
		snap := r.Snapshot()
		if len(snap.ActiveLayers) > 0 {
			summary.ActiveLayers = make([]string, 0, len(snap.ActiveLayers))
			for _, l := range snap.ActiveLayers {
				summary.ActiveLayers = append(summary.ActiveLayers, string(l))
			}
		}
		summary.ExcludeCount = len(snap.Exclude)
	}
	if len(summary.ActiveLayers) == 0 {
		summary.ActiveLayers = []string{string(rules.LayerBuiltin)}
	}
	return summary
}

type limitedBuffer struct {
	buf bytes.Buffer
	max int
}

func (l *limitedBuffer) Write(p []byte) (int, error) {
	if l.max > 0 {
		remaining := l.max - l.buf.Len()
		if remaining <= 0 {
			return len(p), nil
		}
		if len(p) > remaining {
			l.buf.Write(p[:remaining])
			return len(p), nil
		}
	}
	return l.buf.Write(p)
}

// collectRecentLogs reads up to maxLines recent log lines from the resolved
// CLI log source. Missing files or unavailable/failing journalctl are treated
// as empty rather than failing diagnostics.
func collectRecentLogs(ctx context.Context, src cliLogSource, maxLines int) []string {
	if maxLines <= 0 {
		return nil
	}
	switch src.kind {
	case logSourceFile, logSourceServiceLog:
		return readTailLinesFn(src.path, maxLines)
	case logSourceJournalctl:
		if ctx == nil {
			ctx = context.Background()
		}
		jCtx, cancel := context.WithTimeout(ctx, doctorJournalctlTimeout)
		defer cancel()

		out := &limitedBuffer{max: doctorJournalctlMaxSize}
		if err := runJournalctlFn(jCtx, maxLines, false, out, io.Discard); err != nil {
			return nil
		}
		raw := strings.TrimRight(out.buf.String(), "\r\n")
		if raw == "" {
			return nil
		}
		lines := strings.Split(raw, "\n")
		if len(lines) > maxLines {
			lines = lines[len(lines)-maxLines:]
		}
		return lines
	default:
		return nil
	}
}
