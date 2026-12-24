package mobilebridge

import (
	"context"
	"encoding/json"
	"net"
	"strings"
	"time"

	coreconfig "github.com/xihale/snirect/internal/config"
	"github.com/xihale/snirect/internal/diag"
	"github.com/xihale/snirect/internal/rules"
)

// DefaultDiagTimeout is the default per-stage timeout for mobile diagnostics.
const DefaultDiagTimeout = 5 * time.Second

const marshalFallbackJSON = `{"ok":false,"error":"json marshal failed"}`

// DiagnosticExportResponse is the JSON contract returned by mobile ExportDiagnostics bridges.
type DiagnosticExportResponse struct {
	OK     bool                  `json:"ok"`
	Text   string                `json:"text"`
	Report diag.DiagnosticReport `json:"report"`
	Error  string                `json:"error,omitempty"`
}

type probeDNSErrorResponse struct {
	ProbeHost string                `json:"probe_host"`
	OK        bool                  `json:"ok"`
	Results   []diag.DNSProbeResult `json:"results"`
	Error     string                `json:"error"`
}

// MarshalJSON marshals v to JSON, returning a safe error JSON envelope on failure.
func MarshalJSON(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		return marshalFallbackJSON
	}
	return string(b)
}

func formatConfigError(prefix string, err error) string {
	if err == nil {
		return ""
	}
	return prefix + err.Error()
}

// InvalidProbeDNSResponse builds the JSON response for ProbeDNS when config parsing fails.
func InvalidProbeDNSResponse(err error, errPrefix string) string {
	return MarshalJSON(probeDNSErrorResponse{
		ProbeHost: diag.DefaultProbeHost,
		OK:        false,
		Results:   []diag.DNSProbeResult{},
		Error:     formatConfigError(errPrefix, err),
	})
}

// InvalidTestHostResponse builds the 4-stage JSON response for TestHost when config parsing fails.
func InvalidTestHostResponse(host string, err error, errPrefix string) string {
	return MarshalJSON(diag.HostTestResult{
		Host: strings.TrimSpace(host),
		Port: "443",
		OK:   false,
		Stages: []diag.StageResult{
			{
				Name:     diag.StageRules,
				OK:       false,
				Category: diag.CategoryInvalidInput,
				Error:    formatConfigError(errPrefix, err),
			},
			{Name: diag.StageDNS, Skipped: true},
			{Name: diag.StageTLS, Skipped: true},
			{Name: diag.StageCert, Skipped: true},
		},
	})
}

// ProbeDNSJSON runs diag.ProbeDNS and returns the JSON-encoded result.
// If cfgErr is non-nil, it returns an invalid-config JSON payload with errPrefix prepended.
func ProbeDNSJSON(ctx context.Context, cfg *coreconfig.Config, cfgErr error, errPrefix string, dialer *net.Dialer) string {
	if cfgErr != nil {
		return InvalidProbeDNSResponse(cfgErr, errPrefix)
	}
	if ctx == nil {
		ctx = context.Background()
	}
	summary := diag.ProbeDNS(ctx, cfg, diag.Options{
		Dialer:     dialer,
		DNSTimeout: DefaultDiagTimeout,
	})
	return MarshalJSON(summary)
}

// TestHostJSON runs the 4-stage diag.TestHost probe and returns the JSON-encoded result.
// If cfgErr is non-nil, it returns an invalid-config 4-stage HostTestResult JSON payload
// with errPrefix prepended.
func TestHostJSON(ctx context.Context, host string, cfg *coreconfig.Config, cfgErr error, errPrefix string, dialer *net.Dialer) string {
	if cfgErr != nil {
		return InvalidTestHostResponse(host, cfgErr, errPrefix)
	}
	if ctx == nil {
		ctx = context.Background()
	}
	r, _ := rules.LoadRules()
	res := diag.TestHost(ctx, host, cfg, r, diag.Options{
		Dialer:      dialer,
		DNSTimeout:  DefaultDiagTimeout,
		DialTimeout: DefaultDiagTimeout,
		TLSTimeout:  DefaultDiagTimeout,
	})
	return MarshalJSON(res)
}

// ExportDiagnosticsJSON generates a sanitized diagnostic report and returns the
// JSON-encoded DiagnosticExportResponse envelope. If cfgErr is non-nil, it records
// cfgErr.Error() in input.ConfigErr and falls back to coreconfig.PreparsedDefaultConfig.
func ExportDiagnosticsJSON(ctx context.Context, cfg *coreconfig.Config, cfgErr error, input diag.ReportInput, dialer *net.Dialer) string {
	if cfgErr != nil {
		input.ConfigErr = cfgErr.Error()
		cfgCopy := coreconfig.PreparsedDefaultConfig
		cfg = &cfgCopy
	}
	input.Config = cfg
	if ctx == nil {
		ctx = context.Background()
	}
	report := diag.GenerateReport(ctx, input, diag.Options{
		Dialer:     dialer,
		DNSTimeout: DefaultDiagTimeout,
	})
	return MarshalJSON(DiagnosticExportResponse{
		OK:     true,
		Text:   diag.FormatReportText(report),
		Report: report,
	})
}
