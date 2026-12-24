package main

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"

	"github.com/xihale/snirect/internal/diag"
	"github.com/xihale/snirect/internal/mobilebridge"
)

const (
	iosDiagMaxLogLines = 100
	iosTunnelLogName   = "tunnel.log"
)

type iosDiagnosticExportOptions struct {
	ServiceStatus string   `json:"service_status,omitempty"`
	RecentLogs    []string `json:"recent_logs,omitempty"`
}

func (e *coreEngine) probeDNS(configJSON string) string {
	coreCfg, err := e.buildCoreConfig(configJSON)
	return mobilebridge.ProbeDNSJSON(context.Background(), coreCfg, err, "", nil)
}

func (e *coreEngine) testHost(host string, configJSON string) string {
	coreCfg, err := e.buildCoreConfig(configJSON)
	return mobilebridge.TestHostJSON(context.Background(), host, coreCfg, err, "", nil)
}

func (e *coreEngine) exportDiagnostics(configJSON string, caTrustStatus string, appVersion string, optionsJSON string) string {
	coreCfg, err := e.buildCoreConfig(configJSON)

	var opts iosDiagnosticExportOptions
	if trimmedOpts := strings.TrimSpace(optionsJSON); trimmedOpts != "" {
		_ = json.Unmarshal([]byte(trimmedOpts), &opts)
	}

	e.mu.Lock()
	dataDir := e.resolvedDataDirLocked()
	running := e.running
	e.mu.Unlock()

	_, statErr := os.Stat(filepath.Join(dataDir, "ca.crt"))
	certExists := statErr == nil

	trustStatus := strings.TrimSpace(caTrustStatus)
	if trustStatus == "" {
		if certExists {
			trustStatus = "unknown"
		} else {
			trustStatus = "not_found"
		}
	}

	logLines := normalizeRecentLogs(opts.RecentLogs, iosDiagMaxLogLines)
	if len(logLines) == 0 {
		rawLogs := e.getLogs(iosDiagMaxLogLines)
		if strings.TrimSpace(rawLogs) == "" {
			rawLogs = readTailLinesFromFile(filepath.Join(dataDir, iosTunnelLogName), iosDiagMaxLogLines)
		}
		if strings.TrimSpace(rawLogs) != "" {
			logLines = normalizeRecentLogs(strings.Split(rawLogs, "\n"), iosDiagMaxLogLines)
		}
	}

	svcStatus := strings.TrimSpace(opts.ServiceStatus)
	if svcStatus == "" {
		if running {
			svcStatus = "running"
		} else {
			svcStatus = "stopped"
		}
	}

	return mobilebridge.ExportDiagnosticsJSON(context.Background(), coreCfg, err, diag.ReportInput{
		AppVersion:    strings.TrimSpace(appVersion),
		Platform:      "ios",
		ServiceStatus: svcStatus,
		Trust: diag.TrustSummary{
			CertExists: certExists,
			Status:     trustStatus,
		},
		RecentLogs: logLines,
	}, nil)
}

func normalizeRecentLogs(lines []string, maxLines int) []string {
	if len(lines) == 0 || maxLines <= 0 {
		return nil
	}
	out := make([]string, 0, len(lines))
	for _, line := range lines {
		trimmed := strings.TrimRight(line, "\r\n")
		if strings.TrimSpace(trimmed) == "" {
			continue
		}
		out = append(out, trimmed)
	}
	if len(out) == 0 {
		return nil
	}
	if len(out) > maxLines {
		out = out[len(out)-maxLines:]
	}
	return out
}

func readTailLinesFromFile(path string, maxLines int) string {
	if path == "" || maxLines <= 0 {
		return ""
	}
	data, err := os.ReadFile(path)
	if err != nil || len(data) == 0 {
		return ""
	}
	lines := normalizeRecentLogs(strings.Split(string(data), "\n"), maxLines)
	if len(lines) == 0 {
		return ""
	}
	return strings.Join(lines, "\n")
}
