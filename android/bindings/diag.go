package core

import (
	"context"
	"encoding/json"
	"net"
	"os"
	"strings"

	coreconfig "github.com/xihale/snirect/internal/config"
	"github.com/xihale/snirect/internal/diag"
	"github.com/xihale/snirect/internal/mobilebridge"
)

func diagDialer() *net.Dialer {
	appState.mu.Lock()
	active := appState.hasEngine
	proxyOnly := appState.proxyOnly
	appState.mu.Unlock()
	if !active || proxyOnly {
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

func parseMobileDiagConfig(configStr string) (*coreconfig.Config, *Config, error) {
	trimmed := strings.TrimSpace(configStr)
	if trimmed == "" || trimmed == "{}" {
		cfgCopy := coreconfig.PreparsedDefaultConfig
		return &cfgCopy, &Config{}, nil
	}
	var cfg Config
	if err := json.Unmarshal([]byte(trimmed), &cfg); err != nil {
		return nil, nil, err
	}
	coreCfg := buildCoreConfig(&cfg)
	if len(coreCfg.DNS.Nameserver) == 0 {
		coreCfg.DNS.Nameserver = append([]string(nil), coreconfig.PreparsedDefaultConfig.DNS.Nameserver...)
	}
	return coreCfg, &cfg, nil
}

// ProbeDNS probes every DNS upstream in configStr (JSON Config) using the
// shared internal/diag engine and returns a JSON-encoded diag.DNSProbeSummary.
// When the VPN engine is running, outbound probe sockets are protected via
// VpnService.protect so they escape the TUN interface.
func ProbeDNS(configStr string) string {
	coreCfg, _, err := parseMobileDiagConfig(configStr)
	return mobilebridge.ProbeDNSJSON(context.Background(), coreCfg, err, "invalid config JSON: ", diagDialer())
}

// TestHost runs the 4-stage connectivity probe (rules, configured DNS, SNI/TLS
// handshake, certificate verification) for host and returns a JSON-encoded
// diag.HostTestResult.
func TestHost(host string, configStr string) string {
	coreCfg, mobileCfg, err := parseMobileDiagConfig(configStr)
	if err != nil {
		return mobilebridge.InvalidTestHostResponse(host, err, "invalid config JSON: ")
	}

	appState.mu.Lock()
	r := appState.engine.rules
	appState.mu.Unlock()
	if r == nil {
		var loadErr error
		r, loadErr = loadAndroidRules(mobileCfg)
		if loadErr != nil {
			return mobilebridge.InvalidTestHostResponse(host, loadErr, "failed to load rules: ")
		}
	}
	opts := diag.Options{
		Dialer:      diagDialer(),
		DNSTimeout:  mobilebridge.DefaultDiagTimeout,
		DialTimeout: mobilebridge.DefaultDiagTimeout,
		TLSTimeout:  mobilebridge.DefaultDiagTimeout,
	}
	res := diag.TestHost(context.Background(), host, coreCfg, r, opts)
	return mobilebridge.MarshalJSON(res)
}

// ExportDiagnostics generates a sanitized diagnostic report (both formatted
// text and structured JSON) suitable for one-tap sharing on Android.
func ExportDiagnostics(configStr string, caInstalled bool, appVersion string, recentLogs string) string {
	coreCfg, _, err := parseMobileDiagConfig(configStr)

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

	return mobilebridge.ExportDiagnosticsJSON(context.Background(), coreCfg, err, diag.ReportInput{
		AppVersion: appVersion,
		Platform:   "android",
		Trust: diag.TrustSummary{
			CertExists: certExists,
			Status:     trustStatus,
		},
		RecentLogs: logLines,
	}, diagDialer())
}
