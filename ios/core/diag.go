package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/xihale/snirect/internal/config"
	"github.com/xihale/snirect/internal/diag"
	"github.com/xihale/snirect/internal/rules"
)

const iosDiagTimeout = 5 * time.Second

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

func (e *coreEngine) exportDiagnostics(configJSON string, caTrustStatus string, appVersion string) string {
	coreCfg, err := e.buildCoreConfig(configJSON)
	cfgErr := ""
	if err != nil {
		cfgErr = err.Error()
		cfgCopy := config.PreparsedDefaultConfig
		coreCfg = &cfgCopy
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

	rawLogs := e.getLogs(100)
	var logLines []string
	if strings.TrimSpace(rawLogs) != "" {
		logLines = strings.Split(rawLogs, "\n")
	}

	svcStatus := "stopped"
	if running {
		svcStatus = "running"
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
