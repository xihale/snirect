package cli

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/spf13/cobra"
	"github.com/xihale/snirect/internal/color"
	"github.com/xihale/snirect/internal/config"
	"github.com/xihale/snirect/internal/diag"
	"github.com/xihale/snirect/internal/rules"
	"github.com/xihale/snirect/internal/sysproxy"
)

// Package-level seams for deterministic unit tests.
var (
	probeDNSFn      = diag.ProbeDNS
	readTailLinesFn = readTailLines
)

var (
	testJSONFlag   bool
	testTimeoutSec int
	testPortFlag   int
	doctorJSONFlag bool
	doctorExport   bool
	doctorOutput   string
	doctorTimeout  int
)

var testCmd = &cobra.Command{
	Use:   "test <host>",
	Short: "Run staged connectivity test (rules, DNS, SNI/TLS, cert)",
	Long: `Run a 4-stage connectivity diagnostic for a target domain:
  1. Built-in routing & SNI rule evaluation
  2. Configured DNS upstream resolution
  3. TCP dial & TLS handshake with effective SNI
  4. Upstream certificate verification`,
	Args:          cobra.ExactArgs(1),
	SilenceUsage:  true,
	SilenceErrors: true,
	RunE:          runTestCmd,
}

var doctorCmd = &cobra.Command{
	Use:   "doctor",
	Short: "Diagnose Snirect health and export sanitized support reports",
	Long: `Inspect local configuration, daemon port health, CA trust status,
and configured DNS upstream latency. Use --export to write a sanitized
diagnostic report safe for sharing in bug reports.`,
	SilenceUsage:  true,
	SilenceErrors: true,
	RunE:          runDoctorCmd,
}

func init() {
	testCmd.Flags().BoolVar(&testJSONFlag, "json", false, "Output result as JSON")
	testCmd.Flags().IntVar(&testTimeoutSec, "timeout", 5, "Per-stage timeout in seconds")
	testCmd.Flags().IntVar(&testPortFlag, "port", 0, "Override target TCP port (default 443)")

	doctorCmd.Flags().BoolVar(&doctorJSONFlag, "json", false, "Output diagnostic report as JSON")
	doctorCmd.Flags().BoolVar(&doctorExport, "export", false, "Write sanitized diagnostic report to a file")
	doctorCmd.Flags().StringVarP(&doctorOutput, "output", "o", "", "Output file path for --export")
	doctorCmd.Flags().IntVar(&doctorTimeout, "timeout", 5, "Per-upstream DNS probe timeout in seconds")
}

func runTestCmd(cmd *cobra.Command, args []string) error {
	target := args[0]
	if testPortFlag > 0 && testPortFlag <= 65535 && !strings.Contains(target, ":") {
		target = fmt.Sprintf("%s:%d", target, testPortFlag)
	}

	cfg, _, err := loadAppConfig()
	if err != nil {
		cfgCopy := config.PreparsedDefaultConfig
		cfg = &cfgCopy
	}
	r, err := rules.LoadRules()
	if err != nil {
		return fmt.Errorf("failed to load built-in rules: %w", err)
	}

	timeout := time.Duration(testTimeoutSec) * time.Second
	if timeout <= 0 {
		timeout = diag.DefaultDNSTimeout
	}

	res := diag.TestHost(cmd.Context(), target, cfg, r, diag.Options{
		DNSTimeout:  timeout,
		DialTimeout: timeout,
		TLSTimeout:  timeout,
	})

	if testJSONFlag {
		b, merr := json.MarshalIndent(res, "", "  ")
		if merr != nil {
			return merr
		}
		fmt.Fprintln(cmd.OutOrStdout(), string(b))
	} else {
		renderHostTestResult(cmd.OutOrStdout(), res)
	}

	if !res.OK {
		return failedStageError(res)
	}
	return nil
}

func failedStageError(res diag.HostTestResult) error {
	for _, st := range res.Stages {
		if !st.Skipped && !st.OK {
			if st.Category != "" {
				return fmt.Errorf("connectivity test failed at stage %s (%s)", st.Name, st.Category)
			}
			return fmt.Errorf("connectivity test failed at stage %s", st.Name)
		}
	}
	return errors.New("connectivity test failed")
}

func renderHostTestResult(w io.Writer, res diag.HostTestResult) {
	c := color.If
	fmt.Fprintf(w, "\n%sSnirect Connectivity Test: %s:%s%s\n", c(color.Bold)+c(color.Cyan), res.Host, res.Port, c(color.Reset))
	fmt.Fprintln(w, "────────────────────────────────────────────")

	for i, st := range res.Stages {
		var badge string
		switch {
		case st.Skipped:
			badge = fmt.Sprintf("%s[SKIP]%s", c(color.Gray), c(color.Reset))
		case st.OK:
			badge = fmt.Sprintf("%s[PASS]%s", c(color.Green), c(color.Reset))
		default:
			badge = fmt.Sprintf("%s[FAIL]%s", c(color.Red), c(color.Reset))
		}

		timing := ""
		if !st.Skipped {
			timing = fmt.Sprintf(" (%dms)", st.DurationMs)
		}
		fmt.Fprintf(w, "%d. %-6s %s%s", i+1, st.Name, badge, timing)
		if st.Detail != "" {
			fmt.Fprintf(w, "  %s", st.Detail)
		}
		fmt.Fprintln(w)

		if !st.Skipped && !st.OK {
			if st.Category != "" {
				fmt.Fprintf(w, "          Category: %s%s%s\n", c(color.Yellow), st.Category, c(color.Reset))
			}
			if st.Error != "" {
				fmt.Fprintf(w, "          Error:    %s\n", st.Error)
			}
			if st.Hint != "" {
				fmt.Fprintf(w, "          Hint:     %s%s%s\n", c(color.Cyan), st.Hint, c(color.Reset))
			}
		}
	}

	fmt.Fprintln(w, "────────────────────────────────────────────")
	if res.OK {
		fmt.Fprintf(w, "Result: %sPASS%s (total %dms)\n", c(color.Green)+c(color.Bold), c(color.Reset), res.TotalDurationMs)
	} else {
		fmt.Fprintf(w, "Result: %sFAIL%s (total %dms)\n", c(color.Red)+c(color.Bold), c(color.Reset), res.TotalDurationMs)
	}
}

func runDoctorCmd(cmd *cobra.Command, args []string) error {
	appDir, err := getAppDataDirFn()
	if err != nil {
		appDir = "unknown"
	}
	defaultCfgPath := filepath.Join(appDir, "config.toml")
	statusCfg, statusCfgErr := loadConfigFn(defaultCfgPath)

	var cfg *config.Config
	if statusCfgErr == nil {
		if configFile != "" && filepath.Clean(configFile) != filepath.Clean(defaultCfgPath) {
			loaded, loadErr := loadConfigFn(configFile)
			if loadErr == nil {
				cfg = loaded
			}
		} else {
			cfg = statusCfg
		}
	}
	if cfg == nil {
		cfgCopy := config.PreparsedDefaultConfig
		cfg = &cfgCopy
	}

	timeout := time.Duration(doctorTimeout) * time.Second
	if timeout <= 0 {
		timeout = diag.DefaultDNSTimeout
	}

	ctx := cmd.Context()
	if ctx == nil {
		ctx = context.Background()
	}

	logFile := ""
	if statusCfgErr == nil && statusCfg != nil {
		logFile = statusCfg.Log.File
	}
	opts := diag.Options{
		DNSTimeout: timeout,
	}

	var (
		status     statusView
		recentLogs []string
		dnsProbes  diag.DNSProbeSummary
	)

	var wg sync.WaitGroup
	wg.Add(3)

	go func() {
		defer wg.Done()
		status = gatherStatusWithConfig(appDir, statusCfg, statusCfgErr)
	}()

	go func() {
		defer wg.Done()
		recentLogs = readTailLinesFn(logFile, 100)
	}()

	go func() {
		defer wg.Done()
		dnsProbes = probeDNSFn(ctx, cfg, opts)
	}()

	wg.Wait()

	report := buildDoctorReportWithDNS(ctx, status, cfg, recentLogs, &dnsProbes, opts)

	var formatted string
	if doctorJSONFlag {
		var err error
		formatted, err = diag.FormatReportJSON(report)
		if err != nil {
			return err
		}
	} else {
		formatted = diag.FormatReportText(report)
	}

	if doctorExport || doctorOutput != "" {
		outPath := doctorOutput
		if outPath == "" {
			ext := "txt"
			if doctorJSONFlag {
				ext = "json"
			}
			outPath = fmt.Sprintf("snirect-diagnostic-%s.%s", time.Now().UTC().Format("20060102-150405"), ext)
		}
		if err := os.WriteFile(outPath, []byte(formatted), 0o600); err != nil {
			return fmt.Errorf("failed to write diagnostic report to %s: %w", outPath, err)
		}
		fmt.Fprintf(cmd.OutOrStdout(), "Sanitized diagnostic report written to %s\n", outPath)
		return nil
	}

	fmt.Fprint(cmd.OutOrStdout(), formatted)
	return nil
}

func buildDoctorReport(ctx context.Context, v statusView, cfg *config.Config, recentLogs []string, opts diag.Options) diag.DiagnosticReport {
	return buildDoctorReportWithDNS(ctx, v, cfg, recentLogs, nil, opts)
}

func buildDoctorReportWithDNS(ctx context.Context, v statusView, cfg *config.Config, recentLogs []string, dnsProbes *diag.DNSProbeSummary, opts diag.Options) diag.DiagnosticReport {
	trust := diag.TrustSummary{
		CertExists: v.trustReport.CertExists,
	}
	installedCount := 0
	for _, store := range v.trustReport.PresentStores() {
		stateStr := "not_installed"
		switch store.State {
		case sysproxy.TrustInstalled:
			stateStr = "installed"
			installedCount++
		case sysproxy.TrustUnknown:
			stateStr = "unknown"
		}
		trust.Stores = append(trust.Stores, diag.TrustStoreSummary{
			Name:    store.Name,
			State:   stateStr,
			Detail:  store.Detail,
			FixHint: store.FixHint,
		})
	}
	switch {
	case !v.trustReport.CertExists:
		trust.Status = "not_found"
	case installedCount > 0:
		trust.Status = "installed"
	default:
		trust.Status = "not_installed"
	}

	svcStatus := "not_installed"
	switch {
	case v.svcRunning:
		svcStatus = "running"
	case v.svcInstalled:
		svcStatus = "installed"
	case v.svcDetail != "":
		svcStatus = v.svcDetail
	}

	portOccupied := v.portOccupied
	sysProxy := v.systemProxy

	return diag.GenerateReport(ctx, diag.ReportInput{
		AppVersion:     Version,
		Config:         cfg,
		ConfigErr:      v.configErr,
		Trust:          trust,
		PortOccupied:   &portOccupied,
		PortOwner:      v.portOwner,
		SystemProxySet: &sysProxy,
		ServiceStatus:  svcStatus,
		RecentLogs:     recentLogs,
		DNSProbes:      dnsProbes,
	}, opts)
}

func readTailLines(path string, maxLines int) []string {
	if strings.TrimSpace(path) == "" || maxLines <= 0 {
		return nil
	}
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer func() { _ = f.Close() }()

	info, err := f.Stat()
	if err != nil {
		return nil
	}
	size := info.Size()
	if size <= 0 {
		return []string{}
	}

	start, err := findTailStartOffset(f, size, maxLines)
	if err != nil {
		return nil
	}
	if _, err := f.Seek(start, io.SeekStart); err != nil {
		return nil
	}

	lines := make([]string, 0, maxLines)
	scanner := bufio.NewScanner(io.LimitReader(f, size-start))
	scanner.Buffer(make([]byte, 0, 16*1024), 256*1024)
	for scanner.Scan() {
		if len(lines) >= maxLines {
			copy(lines, lines[1:])
			lines[len(lines)-1] = scanner.Text()
		} else {
			lines = append(lines, scanner.Text())
		}
	}
	return lines
}
