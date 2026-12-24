package core

import (
	"context"
	"encoding/json"
	"net"
	"os"
	"strings"
	"time"

	coreconfig "github.com/xihale/snirect/internal/config"
	"github.com/xihale/snirect/internal/diag"
)

const mobileDiagTimeout = 5 * time.Second

// diagnosticExportResponse is the JSON contract returned by ExportDiagnostics.
type diagnosticExportResponse struct {
	OK     bool                  `json:"ok"`
	Text   string                `json:"text"`
	Report diag.DiagnosticReport `json:"report"`
	Error  string                `json:"error,omitempty"`
}

func diagDialer() *net.Dialer {
	appState.mu.Lock()
	active := appState.hasEngine
	appState.mu.Unlock()
	if !active {
		return nil
	}
	cbMutex.RLock()
	cb := lastCb
	cbMutex.RUnlock()
	if cb == nil {
		return nil
	}
	return bypassDialer(cb)
}

func parseMobileDiagConfigs(configStr string) (*Config, *coreconfig.Config, error) {
	trimmed := strings.TrimSpace(configStr)
	if trimmed == "" || trimmed == "{}" {
		cfgCopy := coreconfig.PreparsedDefaultConfig
		return nil, &cfgCopy, nil
	}
	var cfg Config
	if err := json.Unmarshal([]byte(trimmed), &cfg); err != nil {
		return nil, nil, err
	}
	coreCfg := buildCoreConfig(&cfg)
	if len(coreCfg.DNS.Nameserver) == 0 {
		coreCfg.DNS.Nameserver = append([]string(nil), coreconfig.PreparsedDefaultConfig.DNS.Nameserver...)
	}
	return &cfg, coreCfg, nil
}

func parseMobileDiagConfig(configStr string) (*coreconfig.Config, error) {
	_, coreCfg, err := parseMobileDiagConfigs(configStr)
	return coreCfg, err
}

func marshalDiagJSON(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		return `{"ok":false,"error":"json marshal failed"}`
	}
	return string(b)
}

// ProbeDNS probes every DNS upstream in configStr (JSON Config) using the
// shared internal/diag engine and returns a JSON-encoded diag.DNSProbeSummary.
// When the VPN engine is running, outbound probe sockets are protected via
// VpnService.protect so they escape the TUN interface.
func ProbeDNS(configStr string) string {
	coreCfg, err := parseMobileDiagConfig(configStr)
	if err != nil {
		return marshalDiagJSON(struct {
			ProbeHost string                `json:"probe_host"`
			OK        bool                  `json:"ok"`
			Results   []diag.DNSProbeResult `json:"results"`
			Error     string                `json:"error"`
		}{
			ProbeHost: diag.DefaultProbeHost,
			OK:        false,
			Results:   []diag.DNSProbeResult{},
			Error:     "invalid config JSON: " + err.Error(),
		})
	}

	opts := diag.Options{
		Dialer:     diagDialer(),
		DNSTimeout: mobileDiagTimeout,
	}
	summary := diag.ProbeDNS(context.Background(), coreCfg, opts)
	return marshalDiagJSON(summary)
}

// TestHost runs the 4-stage connectivity probe (rules, configured DNS, SNI/TLS
// handshake, certificate verification) for host and returns a JSON-encoded
// diag.HostTestResult.
func TestHost(host string, configStr string) string {
	mobileCfg, coreCfg, err := parseMobileDiagConfigs(configStr)
	if err != nil {
		return marshalDiagJSON(diag.HostTestResult{
			Host: strings.TrimSpace(host),
			Port: "443",
			OK:   false,
			Stages: []diag.StageResult{
				{
					Name:     diag.StageRules,
					OK:       false,
					Category: diag.CategoryInvalidInput,
					Error:    "invalid config JSON: " + err.Error(),
				},
				{Name: diag.StageDNS, Skipped: true},
				{Name: diag.StageTLS, Skipped: true},
				{Name: diag.StageCert, Skipped: true},
			},
		})
	}

	r, err := loadAndroidRules(mobileCfg)
	if err != nil {
		return marshalDiagJSON(diag.HostTestResult{
			Host: strings.TrimSpace(host),
			Port: "443",
			OK:   false,
			Stages: []diag.StageResult{
				{
					Name:     diag.StageRules,
					OK:       false,
					Category: diag.CategoryInvalidInput,
					Error:    "failed to load rules: " + err.Error(),
				},
				{Name: diag.StageDNS, Skipped: true},
				{Name: diag.StageTLS, Skipped: true},
				{Name: diag.StageCert, Skipped: true},
			},
		})
	}
	opts := diag.Options{
		Dialer:      diagDialer(),
		DNSTimeout:  mobileDiagTimeout,
		DialTimeout: mobileDiagTimeout,
		TLSTimeout:  mobileDiagTimeout,
	}
	res := diag.TestHost(context.Background(), host, coreCfg, r, opts)
	return marshalDiagJSON(res)
}

// ExportDiagnostics generates a sanitized diagnostic report (both formatted
// text and structured JSON) suitable for one-tap sharing on Android.
func ExportDiagnostics(configStr string, caInstalled bool, appVersion string, recentLogs string) string {
	coreCfg, err := parseMobileDiagConfig(configStr)
	cfgErr := ""
	if err != nil {
		cfgErr = err.Error()
		cfgCopy := coreconfig.PreparsedDefaultConfig
		coreCfg = &cfgCopy
	}

	caPath, _ := getCAPaths()
	_, statErr := os.Stat(caPath)
	certExists := statErr == nil

	trustStatus := "not_installed"
	if caInstalled {
		trustStatus = "installed"
	} else if !certExists {
		trustStatus = "not_found"
	}

	var logLines []string
	if strings.TrimSpace(recentLogs) != "" {
		logLines = strings.Split(recentLogs, "\n")
		if len(logLines) > 100 {
			logLines = logLines[len(logLines)-100:]
		}
	}

	opts := diag.Options{
		Dialer:     diagDialer(),
		DNSTimeout: mobileDiagTimeout,
	}
	report := diag.GenerateReport(context.Background(), diag.ReportInput{
		AppVersion: appVersion,
		Platform:   "android",
		Config:     coreCfg,
		ConfigErr:  cfgErr,
		Trust: diag.TrustSummary{
			CertExists: certExists,
			Status:     trustStatus,
		},
		RecentLogs: logLines,
	}, opts)

	return marshalDiagJSON(diagnosticExportResponse{
		OK:     true,
		Text:   diag.FormatReportText(report),
		Report: report,
	})
}
