package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"

	"github.com/xihale/snirect/internal/diag"
	"github.com/xihale/snirect/internal/mobilebridge"
)

func (e *coreEngine) probeDNS(configJSON string) string {
	coreCfg, err := e.buildCoreConfig(configJSON)
	return mobilebridge.ProbeDNSJSON(context.Background(), coreCfg, err, "", nil)
}

func (e *coreEngine) testHost(host string, configJSON string) string {
	coreCfg, err := e.buildCoreConfig(configJSON)
	return mobilebridge.TestHostJSON(context.Background(), host, coreCfg, err, "", nil)
}

func (e *coreEngine) exportDiagnostics(configJSON string, caTrustStatus string, appVersion string) string {
	coreCfg, err := e.buildCoreConfig(configJSON)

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
