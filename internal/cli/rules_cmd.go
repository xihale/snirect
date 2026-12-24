package cli

import (
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"github.com/xihale/snirect/internal/color"
	"github.com/xihale/snirect/internal/config"
	"github.com/xihale/snirect/internal/diag"
	coredns "github.com/xihale/snirect/internal/dns"
	"github.com/xihale/snirect/internal/logger"
	"github.com/xihale/snirect/internal/rules"
	"github.com/xihale/snirect/internal/service"
	"github.com/xihale/snirect/internal/update"
)

const defaultUpstreamCacheFile = "rules_upstream.json"

var (
	rulesDAEPolicy   string
	rulesClashPolicy string
	rulesUpdateCheck bool
	rulesUpdateReset bool
	rulesMatchProbe  bool
	rulesPACHost     string
	rulesPACPort     int

	// newRuleSyncClientFn is overridden in unit tests to inject a mock transport.
	newRuleSyncClientFn = func(r *rules.Rules) *update.RuleSyncClient {
		return update.NewRuleSyncClient(r, nil)
	}
	serviceStatusFn = service.Status

	// newRulesMatchResolverFn and testHostFn are overridden in unit tests to verify resolver reuse.
	newRulesMatchResolverFn = coredns.NewResolver
	testHostFn              = diag.TestHost
)

func resolveRulePath(appDir, configured, defaultName string) string {
	p := strings.TrimSpace(configured)
	if p == "" {
		if defaultName == "" {
			return ""
		}
		return filepath.Join(appDir, defaultName)
	}
	if filepath.IsAbs(p) || appDir == "" {
		return p
	}
	return filepath.Join(appDir, p)
}

func resolveRulesOptions(cfg *config.Config, appDir string) rules.LoadOptions {
	if cfg == nil {
		return rules.LoadOptions{
			UpstreamCachePath: resolveRulePath(appDir, "", defaultUpstreamCacheFile),
		}
	}
	return rules.LoadOptions{
		UpstreamCachePath: resolveRulePath(appDir, cfg.Rules.CacheFile, defaultUpstreamCacheFile),
		CustomFilePath:    resolveRulePath(appDir, cfg.Rules.CustomFile, ""),
		Exclude:           cfg.Rules.Exclude,
	}
}

// loadActiveRules loads the composed layered ruleset (built-in + upstream cache
// + custom overlay + exclusions). If the cache or custom file is invalid, it
// falls back cleanly to built-in rules and returns the validation error alongside
// the usable fallback ruleset.
func loadActiveRules(cfg *config.Config, appDir string) (*rules.Rules, error) {
	r, err := rules.LoadLayered(resolveRulesOptions(cfg, appDir))
	if err == nil {
		return r, nil
	}
	fallback, fbErr := rules.LoadRules()
	if fbErr != nil {
		return rules.NewRules(), err
	}
	return fallback, err
}

func loadActiveRulesForCLI(cmd *cobra.Command) (*rules.Rules, error) {
	cfg, appDir, err := loadAppConfig()
	if err != nil {
		// Fall back cleanly to built-in rules if config dir cannot be initialized.
		r, fbErr := rules.LoadRules()
		if fbErr != nil {
			return nil, fmt.Errorf("failed to load rules: %w", fbErr)
		}
		fmt.Fprintf(cmd.ErrOrStderr(), "WARNING: failed to load config, using built-in rules: %v\n", err)
		return r, nil
	}
	r, err := loadActiveRules(cfg, appDir)
	if err != nil {
		fmt.Fprintf(cmd.ErrOrStderr(), "WARNING: failed to load layered rules, falling back to built-in rules: %v\n", err)
	}
	return r, nil
}

var rulesCmd = &cobra.Command{
	Use:   "rules",
	Short: "Inspect, update, and export routing rules",
}

var rulesListCmd = &cobra.Command{
	Use:   "list",
	Short: "Print active layered rules",
	RunE: func(cmd *cobra.Command, args []string) error {
		r, err := loadActiveRulesForCLI(cmd)
		if err != nil {
			return err
		}
		printRulesTo(cmd.OutOrStdout(), r)
		return nil
	},
}

var rulesMatchCmd = &cobra.Command{
	Use:   "match <host>",
	Short: "Test host against active layered rules",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		host := args[0]
		r, err := loadActiveRulesForCLI(cmd)
		if err != nil {
			return err
		}
		cfg, _, cfgErr := loadAppConfig()
		if cfgErr != nil || cfg == nil {
			cfgCopy := config.PreparsedDefaultConfig
			cfg = &cfgCopy
		}

		return runRulesMatch(cmd.Context(), cmd.OutOrStdout(), host, cfg, r, rulesMatchProbe)
	},
}

func runRulesMatch(ctx context.Context, w interface{ Write([]byte) (int, error) }, host string, cfg *config.Config, r *rules.Rules, probe bool) error {
	cleanHost, _, parseErr := diag.ParseHostTarget(host, "443")
	if parseErr != nil {
		cleanHost = host
	}

	var resolver *coredns.Resolver
	var hostTarget string
	if ip, ok := r.GetHost(cleanHost); ok {
		hostTarget = ip
	} else if ip := net.ParseIP(strings.Trim(strings.TrimSpace(cleanHost), "[]")); ip != nil {
		hostTarget = ip.String()
	} else {
		resolver = newRulesMatchResolverFn(cfg, r, coredns.WithDisableAutoECS())
		defer func() { _ = resolver.Close() }()

		resolveCtx, cancel := context.WithTimeout(ctx, diag.DefaultDNSTimeout)
		if resolver.Backend() != nil {
			if ips, upstream, err := resolver.ResolveUpstreamOnly(resolveCtx, cleanHost); err == nil && len(ips) > 0 {
				hostTarget = fmt.Sprintf("%s (dns: %s)", ips[0], upstream)
			} else {
				hostTarget = "<unresolved>"
			}
		} else if ip, err := resolver.Resolve(resolveCtx, cleanHost, nil); err == nil && ip != "" {
			hostTarget = fmt.Sprintf("%s (system dns)", ip)
		} else {
			hostTarget = "<unresolved>"
		}
		cancel()
	}

	var sniTarget string
	if alt, ok := r.GetAlterHostname(cleanHost); ok {
		if alt == "" {
			sniTarget = "<stripped>"
		} else {
			sniTarget = alt
		}
	} else {
		sniTarget = "<unchanged>"
	}

	var certVerifyTarget string
	if pol, ok := r.GetCertVerify(cleanHost); ok {
		switch {
		case pol.Strict:
			certVerifyTarget = "strict"
		case len(pol.Allowed) > 0:
			certVerifyTarget = strings.Join(pol.Allowed, ", ")
		case pol.Enabled:
			certVerifyTarget = "true"
		default:
			certVerifyTarget = "false"
		}
	} else {
		certVerifyTarget = "default (true)"
	}

	ignoreExpiry := r.GetIgnoreExpiry(cleanHost)

	fmt.Fprintf(w, "Host:         %s\n", hostTarget)
	fmt.Fprintf(w, "SNI:          %s\n", sniTarget)
	fmt.Fprintf(w, "CertVerify:   %s\n", certVerifyTarget)
	fmt.Fprintf(w, "IgnoreExpiry: %v\n", ignoreExpiry)

	if probe {
		res := testHostFn(ctx, host, cfg, r, diag.Options{
			Resolver:    resolver,
			DNSTimeout:  5 * time.Second,
			DialTimeout: 5 * time.Second,
			TLSTimeout:  5 * time.Second,
		})
		renderHostTestResult(w, res)
		if !res.OK {
			return failedStageError(res)
		}
	}
	return nil
}

var rulesUpdateCmd = &cobra.Command{
	Use:   "update",
	Short: "Fetch and validate upstream Cealing-Host rules",
	Long: `Fetch the latest Cealing-Host routing rules using primary and mirror fallback.

  snirect rules update          download, validate, and atomically update the local rule cache
  snirect rules update --check  fetch and validate without writing the local cache
  snirect rules update --reset  remove the cached upstream rules and revert to built-in defaults`,
	RunE: runRulesUpdate,
}

func runRulesUpdate(cmd *cobra.Command, args []string) error {
	cfg, appDir, err := loadAppConfig()
	if err != nil {
		return err
	}
	cachePath := resolveRulePath(appDir, cfg.Rules.CacheFile, defaultUpstreamCacheFile)
	out := cmd.OutOrStdout()

	if rulesUpdateReset {
		if err := os.Remove(cachePath); err != nil {
			if os.IsNotExist(err) {
				fmt.Fprintln(out, "No cached upstream rules to reset (already using built-in defaults).")
				return nil
			}
			return fmt.Errorf("failed to remove cached rules %s: %w", cachePath, err)
		}
		fmt.Fprintf(out, "Removed cached upstream rules (%s). Active rules reverted to built-in defaults.\n", cachePath)
		return nil
	}

	activeRules, loadErr := loadActiveRules(cfg, appDir)
	if loadErr != nil {
		logger.Control().Warn("failed to load layered rules before update; using built-in rules for transport", "error", loadErr)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	client := newRuleSyncClientFn(activeRules)
	client.Progress = out
	res, err := client.SyncToFile(ctx, cfg.Rules.UpstreamURLs, cachePath, rulesUpdateCheck)
	if err != nil {
		return fmt.Errorf("failed to update upstream rules: %w", err)
	}

	if rulesUpdateCheck {
		if res.Changed {
			fmt.Fprintf(out, "Upstream rules update available from %s (%d hosts, %d SNI rules, sha256=%s).\n",
				res.SourceURL, res.HostsCount, res.AlterCount, shortHash(res.SHA256))
			fmt.Fprintln(out, "Run 'snirect rules update' without --check to apply.")
		} else {
			fmt.Fprintf(out, "Upstream rules cache is already up to date (%s, sha256=%s).\n",
				res.SourceURL, shortHash(res.SHA256))
		}
		return nil
	}

	if res.Changed {
		fmt.Fprintf(out, "Updated upstream rules from %s (%d hosts, %d SNI rules) -> %s\n",
			res.SourceURL, res.HostsCount, res.AlterCount, res.CachePath)
		printRulesRestartNoticeIfRunning(out, cfg)
	} else {
		fmt.Fprintf(out, "Upstream rules already up to date from %s (%d hosts, %d SNI rules) -> %s\n",
			res.SourceURL, res.HostsCount, res.AlterCount, res.CachePath)
	}
	return nil
}

func printRulesRestartNoticeIfRunning(w io.Writer, cfg *config.Config) {
	_, svcRunning, _ := serviceStatusFn()
	if svcRunning {
		fmt.Fprintln(w, "Note: Snirect service is running; restart it (`snirect service restart`) to apply the updated rules.")
		return
	}
	port := cfg.Server.Port
	if portFlag > 0 {
		port = portFlag
	}
	probe := probeProxyPortFn(port)
	if probe.err == "" && probe.occupied && (probe.owner == "" || looksLikeSnirect(probe.owner)) {
		fmt.Fprintln(w, "Note: Snirect appears to be running; restart Snirect to apply the updated rules.")
	}
}

func shortHash(h string) string {
	if len(h) > 12 {
		return h[:12]
	}
	return h
}

var rulesExportCmd = &cobra.Command{
	Use:   "export",
	Short: "Export active domain rules for upstream routers and PAC",
}

var exportDAECmd = &cobra.Command{
	Use:   "dae",
	Short: "Print active domains as a dae routing block",
	RunE:  runDAEExport,
}

var exportClashCmd = &cobra.Command{
	Use:   "clash",
	Short: "Print active domains as clash rules",
	RunE:  runClashExport,
}

var exportPACCmd = &cobra.Command{
	Use:   "pac",
	Short: "Print builtin domains as a PAC script",
	Long:  "Print a dynamically generated PAC script from built-in rules. Save the output to pac.custom in the config directory to customize PAC routing.",
	RunE:  runPACExport,
}

var rulesDAECmd = &cobra.Command{
	Use:   "dae",
	Short: "Print active domains as a dae routing block",
	RunE:  runDAEExport,
}

var rulesClashCmd = &cobra.Command{
	Use:   "clash",
	Short: "Print active domains as clash rules",
	RunE:  runClashExport,
}

func runDAEExport(cmd *cobra.Command, args []string) error {
	r, err := loadActiveRulesForCLI(cmd)
	if err != nil {
		return err
	}
	suffixes, exacts := r.ExportDomains()
	fmt.Fprint(cmd.OutOrStdout(), rules.FormatDAE(suffixes, exacts, rulesDAEPolicy))
	return nil
}

func runClashExport(cmd *cobra.Command, args []string) error {
	r, err := loadActiveRulesForCLI(cmd)
	if err != nil {
		return err
	}
	suffixes, exacts := r.ExportDomains()
	fmt.Fprint(cmd.OutOrStdout(), rules.FormatClash(suffixes, exacts, rulesClashPolicy))
	return nil
}

func printMatchResult(w io.Writer, r *rules.Rules, host string) {
	res := r.Inspect(host)

	if res.Excluded {
		fmt.Fprintf(w, "Host:         <excluded>\n")
		fmt.Fprintf(w, "SNI:          <unchanged>\n")
		fmt.Fprintf(w, "CertVerify:   default (true)\n")
		fmt.Fprintf(w, "IgnoreExpiry: false\n")
		fmt.Fprintf(w, "Layer:        %s (pattern: %s)\n", rules.LayerExcluded, res.ExcludePattern)
		return
	}

	var hostTarget string
	if res.IP.Matched {
		hostTarget = fmt.Sprintf("%s [%s]", res.IP.Value, res.IP.Layer)
	} else if ips, err := net.LookupHost(host); err == nil && len(ips) > 0 {
		hostTarget = fmt.Sprintf("%s (dns)", ips[0])
	} else {
		hostTarget = "<unresolved>"
	}

	var sniTarget string
	if res.SNI.Matched {
		val := res.SNI.Value
		if val == "" {
			val = "<stripped>"
		}
		sniTarget = fmt.Sprintf("%s [%s]", val, res.SNI.Layer)
	} else {
		sniTarget = "<unchanged>"
	}

	var certVerifyTarget string
	if res.CertVerify.Matched {
		pol := res.CertVerify.Value
		var val string
		switch {
		case pol.Strict:
			val = "strict"
		case len(pol.Allowed) > 0:
			val = strings.Join(pol.Allowed, ", ")
		case pol.Enabled:
			val = "true"
		default:
			val = "false"
		}
		certVerifyTarget = fmt.Sprintf("%s [%s]", val, res.CertVerify.Layer)
	} else {
		certVerifyTarget = "default (true)"
	}

	ignoreStr := fmt.Sprintf("%v", res.IgnoreExpiry.Value)
	if res.IgnoreExpiry.Matched {
		ignoreStr = fmt.Sprintf("%v [%s]", res.IgnoreExpiry.Value, res.IgnoreExpiry.Layer)
	}

	winningLayer := string(res.WinningLayer)
	if winningLayer == "" {
		winningLayer = "none"
	}

	fmt.Fprintf(w, "Host:         %s\n", hostTarget)
	fmt.Fprintf(w, "SNI:          %s\n", sniTarget)
	fmt.Fprintf(w, "CertVerify:   %s\n", certVerifyTarget)
	fmt.Fprintf(w, "IgnoreExpiry: %s\n", ignoreStr)
	fmt.Fprintf(w, "Layer:        %s\n", winningLayer)
}

func runPACExport(cmd *cobra.Command, args []string) error {
	r, err := loadActiveRulesForCLI(cmd)
	if err != nil {
		return err
	}
	suffixes, exacts := r.ExportDomains()
	fmt.Fprint(cmd.OutOrStdout(), rules.FormatPAC(suffixes, exacts, rulesPACHost, rulesPACPort))
	return nil
}

func printRules(r *rules.Rules) {
	printRulesTo(os.Stdout, r)
}

func printRulesTo(w io.Writer, r *rules.Rules) {
	c := color.If
	snap := r.Snapshot()

	layers := make([]string, 0, len(snap.ActiveLayers))
	for _, l := range snap.ActiveLayers {
		layers = append(layers, string(l))
	}
	if len(layers) == 0 {
		layers = []string{string(rules.LayerBuiltin)}
	}
	fmt.Fprintf(w, "\n%s=== Active Rules (layers: %s) ===%s\n",
		c(color.Bold)+c(color.Cyan), strings.Join(layers, ", "), c(color.Reset))

	formatLayer := func(layerMap map[string]rules.RuleLayer, key string) string {
		if l, ok := layerMap[key]; ok && l != "" {
			return string(l)
		}
		return string(rules.LayerBuiltin)
	}

	printMap := func(title string, m map[string]string, layerMap map[string]rules.RuleLayer) {
		if len(m) == 0 {
			return
		}
		fmt.Fprintf(w, "%s[%s]%s\n", c(color.Yellow), title, c(color.Reset))
		keys := make([]string, 0, len(m))
		for k := range m {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			v := m[k]
			if v == "" {
				v = "None"
			}
			fmt.Fprintf(w, "  %s%s%s -> %s%s%s [%s]\n",
				c(color.Green), k, c(color.Reset),
				c(color.Cyan), v, c(color.Reset),
				formatLayer(layerMap, k))
		}
		fmt.Fprintln(w)
	}

	printMap("alter_hostname", snap.AlterHostname, snap.AlterLayers)
	printMap("hosts", snap.Hosts, snap.HostsLayers)

	if len(snap.CertVerify) > 0 {
		fmt.Fprintf(w, "%s[cert_verify]%s\n", c(color.Yellow), c(color.Reset))
		keys := make([]string, 0, len(snap.CertVerify))
		for k := range snap.CertVerify {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			fmt.Fprintf(w, "  %s%s%s -> %s%v%s [%s]\n",
				c(color.Green), k, c(color.Reset),
				c(color.Cyan), snap.CertVerify[k], c(color.Reset),
				formatLayer(snap.CertLayers, k))
		}
		fmt.Fprintln(w)
	}

	if len(snap.IgnoreExpiry) > 0 {
		fmt.Fprintf(w, "%s[ignore_expiry]%s\n", c(color.Yellow), c(color.Reset))
		keys := make([]string, 0, len(snap.IgnoreExpiry))
		for k := range snap.IgnoreExpiry {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			fmt.Fprintf(w, "  %s%s%s -> %s%v%s [%s]\n",
				c(color.Green), k, c(color.Reset),
				c(color.Cyan), snap.IgnoreExpiry[k], c(color.Reset),
				formatLayer(snap.IgnoreLayers, k))
		}
		fmt.Fprintln(w)
	}

	if len(snap.Exclude) > 0 {
		fmt.Fprintf(w, "%s[exclude]%s\n", c(color.Yellow), c(color.Reset))
		for _, p := range snap.Exclude {
			fmt.Fprintf(w, "  %s%s%s [%s]\n", c(color.Green), p, c(color.Reset), rules.LayerExcluded)
		}
		fmt.Fprintln(w)
	}
}

func init() {
	rulesUpdateCmd.Flags().BoolVar(&rulesUpdateCheck, "check", false, "Check for upstream rule updates without writing cache")
	rulesUpdateCmd.Flags().BoolVar(&rulesUpdateReset, "reset", false, "Remove cached upstream rules and revert to built-in defaults")
	rulesMatchCmd.Flags().BoolVar(&rulesMatchProbe, "probe", false, "Run live TCP/TLS SNI and certificate verification probe")
	exportDAECmd.Flags().StringVar(&rulesDAEPolicy, "policy", "snirect", "dae group the rules point to")
	rulesDAECmd.Flags().StringVar(&rulesDAEPolicy, "policy", "snirect", "dae group the rules point to")
	exportClashCmd.Flags().StringVar(&rulesClashPolicy, "policy", "snirect", "clash policy the rules point to")
	rulesClashCmd.Flags().StringVar(&rulesClashPolicy, "policy", "snirect", "clash policy the rules point to")
	exportPACCmd.Flags().StringVar(&rulesPACHost, "host", config.PreparsedDefaultConfig.Server.PACHost, "proxy host written into the PAC script")
	exportPACCmd.Flags().IntVarP(&rulesPACPort, "port", "p", config.PreparsedDefaultConfig.Server.Port, "proxy port written into the PAC script")

	rulesDAECmd.Hidden = true
	rulesClashCmd.Hidden = true

	rulesExportCmd.AddCommand(exportDAECmd, exportClashCmd, exportPACCmd)
	rulesCmd.AddCommand(rulesListCmd, rulesMatchCmd, rulesUpdateCmd, rulesExportCmd, rulesDAECmd, rulesClashCmd)
}
