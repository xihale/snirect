package main

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/xihale/snirect/internal/config"
	"github.com/xihale/snirect/internal/diag"
	"github.com/xihale/snirect/internal/rules"
)

const (
	iosDiagTimeout     = 5 * time.Second
	iosDiagMaxLogLines = 100
	iosTunnelLogName   = "tunnel.log"
)

type iosDiagnosticExportOptions struct {
	ServiceStatus string   `json:"service_status,omitempty"`
	RecentLogs    []string `json:"recent_logs,omitempty"`
}

type iosDiagnosticExportResponse struct {
	OK     bool                  `json:"ok"`
	Text   string                `json:"text"`
	Report diag.DiagnosticReport `json:"report"`
	Error  string                `json:"error,omitempty"`
}

func (e *coreEngine) probeDNS(configJSON string) string {
	coreCfg, err := e.buildCoreConfig(configJSON)
	if err != nil {
		return mustMarshalJSON(struct {
			ProbeHost string                `json:"probe_host"`
			OK        bool                  `json:"ok"`
			Results   []diag.DNSProbeResult `json:"results"`
			Error     string                `json:"error"`
		}{
			ProbeHost: diag.DefaultProbeHost,
			OK:        false,
			Results:   []diag.DNSProbeResult{},
			Error:     err.Error(),
		})
	}
	summary := diag.ProbeDNS(context.Background(), coreCfg, diag.Options{
		DNSTimeout: iosDiagTimeout,
	})
	return mustMarshalJSON(summary)
}

func (e *coreEngine) testHost(host string, configJSON string) string {
	coreCfg, err := e.buildCoreConfig(configJSON)
	if err != nil {
		return mustMarshalJSON(diag.HostTestResult{
			Host: strings.TrimSpace(host),
			Port: "443",
			OK:   false,
			Stages: []diag.StageResult{
				{
					Name:     diag.StageRules,
					OK:       false,
					Category: diag.CategoryInvalidInput,
					Error:    err.Error(),
				},
				{Name: diag.StageDNS, Skipped: true},
				{Name: diag.StageTLS, Skipped: true},
				{Name: diag.StageCert, Skipped: true},
			},
		})
	}
	r, _ := rules.LoadRules()
	res := diag.TestHost(context.Background(), host, coreCfg, r, diag.Options{
		DNSTimeout:  iosDiagTimeout,
		DialTimeout: iosDiagTimeout,
		TLSTimeout:  iosDiagTimeout,
	})
	return mustMarshalJSON(res)
}

func (e *coreEngine) exportDiagnostics(configJSON string, caTrustStatus string, appVersion string, optionsJSON string) string {
	coreCfg, err := e.buildCoreConfig(configJSON)
	cfgErr := ""
	if err != nil {
		cfgErr = err.Error()
		cfgCopy := config.PreparsedDefaultConfig
		coreCfg = &cfgCopy
	}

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

	report := diag.GenerateReport(context.Background(), diag.ReportInput{
		AppVersion:    strings.TrimSpace(appVersion),
		Platform:      "ios",
		Config:        coreCfg,
		ConfigErr:     cfgErr,
		ServiceStatus: svcStatus,
		Trust: diag.TrustSummary{
			CertExists: certExists,
			Status:     trustStatus,
		},
		RecentLogs: logLines,
	}, diag.Options{
		DNSTimeout: iosDiagTimeout,
	})

	return mustMarshalJSON(iosDiagnosticExportResponse{
		OK:     true,
		Text:   diag.FormatReportText(report),
		Report: report,
	})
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
