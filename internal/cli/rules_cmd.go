package cli

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"github.com/xihale/snirect/internal/color"
	"github.com/xihale/snirect/internal/config"
	"github.com/xihale/snirect/internal/diag"
	coredns "github.com/xihale/snirect/internal/dns"
	"github.com/xihale/snirect/internal/rules"
)

var (
	rulesDAEPolicy   string
	rulesClashPolicy string
	rulesMatchProbe  bool
	rulesPACHost     string
	rulesPACPort     int
)

var rulesCmd = &cobra.Command{
	Use:   "rules",
	Short: "Inspect and export routing rules",
}

var rulesListCmd = &cobra.Command{
	Use:   "list",
	Short: "Print built-in rules",
	RunE: func(cmd *cobra.Command, args []string) error {
		r, err := rules.LoadRules()
		if err != nil {
			return fmt.Errorf("failed to load builtin rules: %w", err)
		}
		printRules(r)
		return nil
	},
}

var rulesMatchCmd = &cobra.Command{
	Use:   "match <host>",
	Short: "Test host against built-in rules",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		host := args[0]
		r, err := rules.LoadRules()
		if err != nil {
			return fmt.Errorf("failed to load builtin rules: %w", err)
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

	var hostTarget string
	if ip, ok := r.GetHost(cleanHost); ok {
		hostTarget = ip
	} else {
		resolver := coredns.NewResolver(cfg, r)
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
		res := diag.TestHost(ctx, host, cfg, r, diag.Options{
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

var rulesExportCmd = &cobra.Command{
	Use:   "export",
	Short: "Export builtin domain rules for upstream routers and PAC",
}

var exportDAECmd = &cobra.Command{
	Use:   "dae",
	Short: "Print builtin domains as a dae routing block",
	RunE:  runDAEExport,
}

var exportClashCmd = &cobra.Command{
	Use:   "clash",
	Short: "Print builtin domains as clash rules",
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
	Short: "Print builtin domains as a dae routing block",
	RunE:  runDAEExport,
}

var rulesClashCmd = &cobra.Command{
	Use:   "clash",
	Short: "Print builtin domains as clash rules",
	RunE:  runClashExport,
}

func runDAEExport(cmd *cobra.Command, args []string) error {
	r, err := rules.LoadRules()
	if err != nil {
		return fmt.Errorf("failed to load builtin rules: %w", err)
	}
	suffixes, exacts := r.ExportDomains()
	fmt.Print(rules.FormatDAE(suffixes, exacts, rulesDAEPolicy))
	return nil
}

func runClashExport(cmd *cobra.Command, args []string) error {
	r, err := rules.LoadRules()
	if err != nil {
		return fmt.Errorf("failed to load builtin rules: %w", err)
	}
	suffixes, exacts := r.ExportDomains()
	fmt.Print(rules.FormatClash(suffixes, exacts, rulesClashPolicy))
	return nil
}

func runPACExport(cmd *cobra.Command, args []string) error {
	r, err := rules.LoadRules()
	if err != nil {
		return fmt.Errorf("failed to load builtin rules: %w", err)
	}
	suffixes, exacts := r.ExportDomains()
	fmt.Fprint(cmd.OutOrStdout(), rules.FormatPAC(suffixes, exacts, rulesPACHost, rulesPACPort))
	return nil
}

func printRules(r *rules.Rules) {
	c := color.If
	fmt.Printf("\n%s=== Built-in Rules ===%s\n", c(color.Bold)+c(color.Cyan), c(color.Reset))

	printMap := func(title string, m map[string]string) {
		if len(m) == 0 {
			return
		}
		fmt.Printf("%s[%s]%s\n", c(color.Yellow), title, c(color.Reset))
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
			fmt.Printf("  %s%s%s -> %s%s%s\n", c(color.Green), k, c(color.Reset), c(color.Cyan), v, c(color.Reset))
		}
		fmt.Println()
	}

	printMap("alter_hostname", r.AlterHostname)
	printMap("hosts", r.Hosts)

	if len(r.CertVerify) > 0 {
		fmt.Printf("%s[cert_verify]%s\n", c(color.Yellow), c(color.Reset))
		keys := make([]string, 0, len(r.CertVerify))
		for k := range r.CertVerify {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			fmt.Printf("  %s%s%s -> %s%v%s\n", c(color.Green), k, c(color.Reset), c(color.Cyan), r.CertVerify[k], c(color.Reset))
		}
	}
}

func init() {
	rulesMatchCmd.Flags().BoolVar(&rulesMatchProbe, "probe", false, "Run live TCP/TLS SNI and certificate verification probe")
	exportDAECmd.Flags().StringVar(&rulesDAEPolicy, "policy", "snirect", "dae group the rules point to")
	rulesDAECmd.Flags().StringVar(&rulesDAEPolicy, "policy", "snirect", "dae group the rules point to")
	exportClashCmd.Flags().StringVar(&rulesClashPolicy, "policy", "snirect", "clash policy the rules point to")
	rulesClashCmd.Flags().StringVar(&rulesClashPolicy, "policy", "snirect", "clash policy the rules point to")
	exportPACCmd.Flags().StringVar(&rulesPACHost, "host", config.PreparsedDefaultConfig.Server.PACHost, "proxy host written into the PAC script")
	exportPACCmd.Flags().IntVar(&rulesPACPort, "port", config.PreparsedDefaultConfig.Server.Port, "proxy port written into the PAC script")

	rulesDAECmd.Hidden = true
	rulesClashCmd.Hidden = true

	rulesExportCmd.AddCommand(exportDAECmd, exportClashCmd, exportPACCmd)
	rulesCmd.AddCommand(rulesListCmd, rulesMatchCmd, rulesExportCmd, rulesDAECmd, rulesClashCmd)
}
