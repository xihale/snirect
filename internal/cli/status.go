package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/spf13/cobra"
	"github.com/xihale/snirect/internal/color"
	"github.com/xihale/snirect/internal/config"
	"github.com/xihale/snirect/internal/proxy"
	"github.com/xihale/snirect/internal/service"
	"github.com/xihale/snirect/internal/sysproxy"
)

// Package-level seams for deterministic unit tests.
var (
	serviceStatusFn   = service.Status
	getAppDataDirFn   = config.GetAppDataDir
	loadConfigFn      = config.LoadConfig
	fetchProxyStatsFn = fetchProxyStats
	statusHTTPTimeout = 1 * time.Second
)

var statusCmd = &cobra.Command{
	Use:   "status",
	Short: "Show comprehensive status",
	Run: func(cmd *cobra.Command, args []string) {
		if showConfig {
			printConfigAndRules()
			return
		}
		printStatus()
	},
}

var showConfig bool

func init() {
	statusCmd.Flags().BoolVar(&showConfig, "show-config", false, "Print loaded config and built-in rules")
	_ = statusCmd.Flags().MarkHidden("show-config")
}

// statusView is the normalized shape gatherStatus produces and
// renderStatus consumes. There is exactly one renderer for one data source.
type statusView struct {
	appDir          string
	configPath      string
	cfg             *config.Config
	configPort      int    // 0 = unknown
	configErr       string // non-empty = config failed to load
	portOccupied    bool   // a process is listening on configPort
	portOwner       string // process name owning configPort (best-effort)
	portErr         string // non-empty when the port probe itself failed
	stats           *proxy.Stats
	trustReport     sysproxy.TrustReport
	systemProxy     bool
	systemProxyMode sysproxy.ProxyMode
	upstreamProxy   string
	svcRunning      bool
	svcInstalled    bool
	svcDetail       string
	logFile         string
}

// printStatus shows the snirect status. There is no longer a live daemon HTTP
// surface to query, so status is read entirely from disk plus a probe of the
// configured proxy port to infer whether the proxy is up.
func printStatus() {
	v := gatherStatus()
	c := color.If
	fmt.Printf("\n%sSnirect Status%s\n", c(color.Bold)+c(color.Cyan), c(color.Reset))
	fmt.Println("────────────────────────────────────────────")
	renderStatus(v)
}

// gatherStatus reads config/cert/proxy/service from disk and platform tools,
// then probes the configured proxy port to infer runtime proxy health.
func gatherStatus() statusView {
	appDir, err := getAppDataDirFn()
	if err != nil {
		appDir = "unknown"
	}
	cfgPath := resolveConfigPath(appDir)
	cfg, cfgErr := loadConfigFn(cfgPath)
	return gatherStatusWithConfig(appDir, cfgPath, cfg, cfgErr)
}

// gatherStatusFor gathers status from an already-loaded config/appDir pair so
// callers using loadCLIRuntime do not parse config.toml twice.
func gatherStatusFor(cfg *config.Config, appDir string, cfgErr error) statusView {
	if appDir == "" {
		appDir = "unknown"
	}
	return gatherStatusWithConfig(appDir, resolveConfigPath(appDir), cfg, cfgErr)
}

// gatherStatusWithConfig runs trust, system-proxy, service, and port probes
// concurrently using an already-loaded config so callers such as runDoctorCmd
// do not parse config.toml twice.
func gatherStatusWithConfig(appDir, cfgPath string, cfg *config.Config, cfgErr error) statusView {
	v := statusView{
		appDir:     appDir,
		configPath: resolveConfigPath(appDir),
	}
	if cfgErr != nil {
		v.configErr = cfgErr.Error()
	} else if cfg != nil {
		v.cfg = cfg
		v.configPort = cfg.Server.Port
		v.logFile = cfg.Log.File
		if cfg.Server.Upstream.Enabled() {
			v.upstreamProxy = cfg.Server.Upstream.RedactedURL()
		}
	}

	cp := filepath.Join(appDir, "certs", "root.crt")

	var (
		trustReport     sysproxy.TrustReport
		systemProxy     bool
		systemProxyMode sysproxy.ProxyMode
		svcInstalled    bool
		svcRunning      bool
		svcDetail       string
		portRes         portProbe
	)

	var wg sync.WaitGroup
	wg.Add(4)

	go func() {
		defer wg.Done()
		trustReport = inspectTrustFn(cp)
	}()

	go func() {
		defer wg.Done()
		st := systemProxyStatusFn()
		systemProxy = st.Enabled
		systemProxyMode = st.Mode
	}()

	go func() {
		defer wg.Done()
		svcInstalled, svcRunning, svcDetail = serviceStatusFn()
	}()

	// Query the loopback runtime stats endpoint concurrently with the OS
	// probes; fall back to the OS port probe when the daemon is not running or
	// returns a non-200 response.
	var stats *proxy.Stats
	var probeWg sync.WaitGroup
	go func() {
		defer wg.Done()
		if v.configPort > 0 {
			if s, err := fetchProxyStatsFn(v.configPort); err == nil && s != nil {
				stats = s
			}
		}
		if stats != nil {
			return
		}
		probeWg.Add(1)
		go func() {
			defer probeWg.Done()
			portRes = probeProxyPortFn(v.configPort)
		}()
	}()

	wg.Wait()
	probeWg.Wait()

	v.trustReport = trustReport
	v.systemProxy = systemProxy
	v.systemProxyMode = systemProxyMode
	v.svcInstalled = svcInstalled
	v.svcRunning = svcRunning
	v.svcDetail = svcDetail
	if stats != nil {
		v.stats = stats
		v.portOccupied = true
		v.portOwner = "snirect"
	} else {
		v.portOccupied = portRes.occupied
		v.portOwner = portRes.owner
		v.portErr = portRes.err
	}
	return v
}

// fetchProxyStats queries the local proxy's loopback status endpoint with a
// short timeout and Proxy explicitly disabled so system proxy env vars cannot
// cause a redirect loop.
func fetchProxyStats(port int) (*proxy.Stats, error) {
	if port <= 0 {
		return nil, errors.New("no proxy port configured")
	}
	tr := &http.Transport{Proxy: nil}
	defer tr.CloseIdleConnections()

	client := &http.Client{
		Timeout:   statusHTTPTimeout,
		Transport: tr,
	}
	resp, err := client.Get(fmt.Sprintf("http://127.0.0.1:%d/_snirect/status", port))
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("status endpoint returned HTTP %d", resp.StatusCode)
	}
	var stats proxy.Stats
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&stats); err != nil {
		return nil, err
	}
	return &stats, nil
}

// renderStatus is the single printer for a statusView.
func renderStatus(v statusView) {
	renderStatusTo(os.Stdout, v)
}

func renderStatusTo(w io.Writer, v statusView) {
	c := color.If
	header := func(title string) { fmt.Fprintf(w, "\n%s%s%s\n", c(color.Bold), title, c(color.Reset)) }

	header("Config")
	fmt.Fprintf(w, "  Directory: %s\n", v.appDir)
	if v.configPath != "" && v.configPath != filepath.Join(v.appDir, "config.toml") {
		fmt.Fprintf(w, "  File:      %s\n", v.configPath)
	}
	switch {
	case v.configErr != "":
		fmt.Fprintf(w, "  Status:    %sload error%s (%s)\n", c(color.Yellow), c(color.Reset), v.configErr)
	default:
		fmt.Fprintf(w, "  Status:    %sloaded%s\n", c(color.Green), c(color.Reset))
	}
	if v.configPort != 0 {
		fmt.Fprintf(w, "  Port:      %d\n", v.configPort)
	}

	header("Daemon")
	switch {
	case v.stats != nil:
		fmt.Fprintf(w, "  Port:      %s%d in use by snirect%s  (proxy running)\n", c(color.Green), v.configPort, c(color.Reset))
		fmt.Fprintf(w, "  Uptime:    %s\n", formatUptime(v.stats.UptimeSeconds))
		fmt.Fprintf(w, "  Conns:     %d active\n", v.stats.ActiveConns)
		fmt.Fprintf(w, "  Hits:      %d MITM, %d passthrough\n", v.stats.MITMHits, v.stats.PassthroughHits)
		fmt.Fprintf(w, "  Traffic:   %s sent, %s received\n", formatBytes(v.stats.BytesSent), formatBytes(v.stats.BytesReceived))
	case v.portErr != "":
		// Probe failed (no port configured, or lsof/netstat unavailable).
		fmt.Fprintf(w, "  Port:      %s%s%s\n", c(color.Gray), v.portErr, c(color.Reset))
	case !v.portOccupied:
		fmt.Fprintf(w, "  Port:      %s%d not listening%s  (start with: snirect run)\n", c(color.Gray), v.configPort, c(color.Reset))
	case looksLikeSnirect(v.portOwner):
		fmt.Fprintf(w, "  Port:      %s%d in use by snirect%s  (proxy running)\n", c(color.Green), v.configPort, c(color.Reset))
	default:
		// Someone else is squatting the configured port — almost certainly a
		// misconfiguration, surface it loudly.
		fmt.Fprintf(w, "  Port:      %s%d in use by `%s`%s  — expected snirect!\n", c(color.Yellow), v.configPort, v.portOwner, c(color.Reset))
	}

	header("Certificate")
	if !v.trustReport.CertExists {
		fmt.Fprintf(w, "  File:       %snot found%s  → snirect cert install\n", c(color.Red), c(color.Reset))
	} else {
		fmt.Fprintf(w, "  File:       %sexists%s\n", c(color.Green), c(color.Reset))
		for _, store := range v.trustReport.PresentStores() {
			label := fmt.Sprintf("%-11s", store.Name+":")
			switch store.State {
			case sysproxy.TrustInstalled:
				detail := ""
				if store.Detail != "" {
					detail = fmt.Sprintf(" (%s)", store.Detail)
				}
				fmt.Fprintf(w, "  %s %sinstalled%s%s\n", label, c(color.Green), c(color.Reset), detail)
			case sysproxy.TrustUnknown:
				detail := ""
				if store.Detail != "" {
					detail = fmt.Sprintf(" (%s)", store.Detail)
				}
				hint := ""
				if store.FixHint != "" {
					hint = fmt.Sprintf("  → %s", store.FixHint)
				}
				fmt.Fprintf(w, "  %s %sunknown%s%s%s\n", label, c(color.Yellow), c(color.Reset), detail, hint)
			default:
				detail := ""
				if store.Detail != "" {
					detail = fmt.Sprintf(" (%s)", store.Detail)
				}
				hint := ""
				if store.FixHint != "" {
					hint = fmt.Sprintf("  → %s", store.FixHint)
				}
				fmt.Fprintf(w, "  %s %snot installed%s%s%s\n", label, c(color.Red), c(color.Reset), detail, hint)
			}
			if shouldShowSubStores(store) {
				for _, sub := range store.SubStores {
					subDetail := ""
					if sub.Detail != "" {
						subDetail = fmt.Sprintf(" (%s)", sub.Detail)
					}
					fmt.Fprintf(w, "    - %s: %s%s\n", sub.Name, sub.State, subDetail)
				}
			}
		}
	}

	header("Proxy")
	if v.systemProxy {
		if v.systemProxyMode != "" && v.systemProxyMode != sysproxy.ProxyModeNone {
			fmt.Fprintf(w, "  System:    %senabled%s (%s)\n", c(color.Green), c(color.Reset), v.systemProxyMode)
		} else {
			fmt.Fprintf(w, "  System:    %senabled%s\n", c(color.Green), c(color.Reset))
		}
	} else {
		fmt.Fprintf(w, "  System:    %snot set%s  → snirect proxy on\n", c(color.Red), c(color.Reset))
	}
	if v.upstreamProxy != "" {
		fmt.Fprintf(w, "  Upstream:  %s\n", v.upstreamProxy)
	}

	header("Service")
	switch {
	case v.svcRunning:
		fmt.Fprintf(w, "  Status:    %srunning%s\n", c(color.Green), c(color.Reset))
	case v.svcInstalled:
		fmt.Fprintf(w, "  Status:    %sinstalled%s (%s)\n", c(color.Yellow), c(color.Reset), v.svcDetail)
	case v.svcDetail != "":
		fmt.Fprintf(w, "  Status:    %s%s%s\n", c(color.Yellow), v.svcDetail, c(color.Reset))
	default:
		fmt.Fprintf(w, "  Status:    %snot installed%s\n", c(color.Red), c(color.Reset))
	}

	header("Quick Commands")
	fmt.Fprintln(w, "  Run:             snirect run -s")
	fmt.Fprintln(w, "  Install service: snirect service install -s")
	fmt.Fprintln(w, "  Install CA:      snirect cert install")
	fmt.Fprintln(w, "  Enable proxy:    snirect proxy on")
	fmt.Fprintf(w, "  Logs:            %s\n", logHint(v.logFile, v.appDir))
	fmt.Fprintln(w, "────────────────────────────────────────────")
}

func formatUptime(seconds int64) string {
	if seconds < 0 {
		seconds = 0
	}
	d := seconds / 86400
	h := (seconds % 86400) / 3600
	m := (seconds % 3600) / 60
	s := seconds % 60
	switch {
	case d > 0:
		return fmt.Sprintf("%dd %dh %dm", d, h, m)
	case h > 0:
		return fmt.Sprintf("%dh %dm %ds", h, m, s)
	case m > 0:
		return fmt.Sprintf("%dm %ds", m, s)
	default:
		return fmt.Sprintf("%ds", s)
	}
}

func formatBytes(b uint64) string {
	const unit = 1024
	if b < unit {
		return fmt.Sprintf("%d B", b)
	}
	div, exp := uint64(unit), 0
	for n := b / unit; n >= unit && exp < 3; n /= unit {
		div *= unit
		exp++
	}
	units := [...]string{"KiB", "MiB", "GiB", "TiB"}
	return fmt.Sprintf("%.1f %s", float64(b)/float64(div), units[exp])
}

func logHint(logFile, appDir string) string {
	resolved := config.ResolveLogFile(&config.Config{Log: config.LogConfig{File: logFile}}, appDir)
	if resolved != "" {
		return fmt.Sprintf("snirect logs -f  (%s)", resolved)
	}
	switch cliGOOS() {
	case "linux":
		return "snirect logs -f  (journalctl --user -u snirect)"
	case "darwin", "windows":
		if defaultPath, err := defaultServiceLogPathFn(); err == nil && defaultPath != "" {
			return fmt.Sprintf("snirect logs -f  (%s)", defaultPath)
		}
		return "snirect logs -f"
	default:
		return "snirect logs -f  (console output)"
	}
}

// --- config & rules dump (`snirect status --show-config`) -----------------

// printConfigAndRules prints the effective config (as TOML) and the built-in
// routing rules, with ANSI coloring. Reached via `snirect status --show-config`.
func printConfigAndRules() {
	cfg, appDir, err := loadAppConfig()
	if err != nil {
		fmt.Printf("config load error: %v\n", err)
		return
	}

	r, err := loadActiveRules(cfg, appDir)
	if err != nil {
		fmt.Printf("WARNING: failed to load layered rules, using built-in defaults: %v\n", err)
	}

	printConfig(cfg)
	printRules(r)
}
