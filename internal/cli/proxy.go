package cli

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"

	"github.com/spf13/cobra"
	"github.com/xihale/snirect/internal/config"
	"github.com/xihale/snirect/internal/sysproxy"
)

var (
	setSystemPAC        = sysproxy.SetPAC
	clearSystemPAC      = sysproxy.ClearPAC
	setSystemGlobal     = sysproxy.SetGlobalProxy
	clearSystemGlobal   = sysproxy.ClearGlobalProxy
	systemProxyStatusFn = sysproxy.SystemProxyStatus
	probeProxyPortFn    = probeProxyPort

	proxyOnModeFlag  string
	proxyOnForceFlag bool
	proxyEnvUnset    bool
	proxyEnvShell    string
)

var proxyEnvVars = []string{
	"http_proxy",
	"https_proxy",
	"HTTP_PROXY",
	"HTTPS_PROXY",
}

var proxyCmd = &cobra.Command{
	Use:   "proxy",
	Short: "Manage system proxy settings",
}

var proxyOnCmd = &cobra.Command{
	Use:     "on",
	Aliases: []string{"set"},
	Short:   "Enable system proxy (PAC or global HTTP/HTTPS)",
	RunE: func(cmd *cobra.Command, args []string) error {
		cfg, _, err := loadAppConfig()
		if err != nil {
			return err
		}
		port := cfg.Server.Port
		if portFlag > 0 {
			port = portFlag
		}

		mode := cfg.Server.EffectiveProxyMode()
		if strings.TrimSpace(proxyOnModeFlag) != "" {
			mode = config.ProxyMode(strings.ToLower(strings.TrimSpace(proxyOnModeFlag)))
		}

		switch mode {
		case config.ProxyModePAC, config.ProxyModeGlobal:
			if !proxyOnForceFlag {
				probe := probeProxyPortFn(port)
				if probe.err != "" {
					fmt.Fprintf(cmd.ErrOrStderr(), "WARNING: unable to verify listener on port %d (%s); proceeding\n", port, probe.err)
				} else if !probe.occupied {
					return fmt.Errorf("snirect is not listening on port %d; refusing to enable system proxy to avoid breaking traffic (start Snirect with `snirect run` or pass `--force` to override)", port)
				} else if probe.owner != "" && !looksLikeSnirect(probe.owner) {
					return fmt.Errorf("port %d is in use by %q, not snirect; refusing to enable system proxy (stop the conflicting process, change server.port, or pass `--force` to override)", port, probe.owner)
				}
			}
		case config.ProxyModeNone:
			fmt.Fprintln(cmd.OutOrStdout(), "System proxy mode is none; nothing enabled")
			return nil
		default:
			return fmt.Errorf("invalid proxy mode %q: must be one of \"pac\", \"global\", \"none\"", mode)
		}

		switch mode {
		case config.ProxyModePAC:
			url := pacURL("127.0.0.1", port)
			if err := setSystemPAC(url); err != nil {
				return fmt.Errorf("failed to enable system proxy: %w", err)
			}
			fmt.Fprintf(cmd.OutOrStdout(), "System proxy enabled: %s\n", url)
			return nil
		case config.ProxyModeGlobal:
			if err := setSystemGlobal("127.0.0.1", port); err != nil {
				return fmt.Errorf("failed to enable global system proxy: %w", err)
			}
			fmt.Fprintf(cmd.OutOrStdout(), "System global proxy enabled: 127.0.0.1:%d\n", port)
			return nil
		default:
			return fmt.Errorf("invalid proxy mode %q: must be one of \"pac\", \"global\", \"none\"", mode)
		}
	},
}

var proxyOffCmd = &cobra.Command{
	Use:     "off",
	Aliases: []string{"unset", "clear"},
	Short:   "Disable system proxy settings",
	RunE: func(cmd *cobra.Command, args []string) error {
		var (
			wg        sync.WaitGroup
			errPAC    error
			errGlobal error
		)
		wg.Add(2)
		go func() {
			defer wg.Done()
			errPAC = clearSystemPAC()
		}()
		go func() {
			defer wg.Done()
			errGlobal = clearSystemGlobal()
		}()
		wg.Wait()

		if errPAC == nil && errGlobal == nil {
			fmt.Fprintln(cmd.OutOrStdout(), "System proxy disabled")
			return nil
		}
		if errPAC == nil && errors.Is(errGlobal, sysproxy.ErrUnsupportedDesktop) {
			fmt.Fprintln(cmd.OutOrStdout(), "System proxy disabled")
			return nil
		}
		if errGlobal == nil && errors.Is(errPAC, sysproxy.ErrUnsupportedDesktop) {
			fmt.Fprintln(cmd.OutOrStdout(), "System proxy disabled")
			return nil
		}

		var errs []error
		if errPAC != nil {
			errs = append(errs, errPAC)
		}
		if errGlobal != nil && !errors.Is(errGlobal, sysproxy.ErrUnsupportedDesktop) {
			errs = append(errs, errGlobal)
		}
		return fmt.Errorf("failed to disable system proxy: %w", errors.Join(errs...))
	},
}

var proxyStatusCmd = &cobra.Command{
	Use:   "status",
	Short: "Show system proxy status",
	Run: func(cmd *cobra.Command, args []string) {
		st := systemProxyStatusFn()
		if st.Enabled {
			if st.Mode != "" && st.Mode != sysproxy.ProxyModeNone {
				fmt.Fprintf(cmd.OutOrStdout(), "System proxy: enabled (%s)\n", st.Mode)
			} else {
				fmt.Fprintln(cmd.OutOrStdout(), "System proxy: enabled")
			}
		} else {
			fmt.Fprintln(cmd.OutOrStdout(), "System proxy: disabled")
		}

		if cfg, _, err := loadAppConfigFn(); err == nil && cfg != nil && cfg.Server.Upstream.Enabled() {
			if redacted := cfg.Server.Upstream.RedactedURL(); redacted != "" {
				fmt.Fprintf(cmd.OutOrStdout(), "Upstream proxy: %s\n", redacted)
			}
		}
	},
}

var proxyEnvCmd = &cobra.Command{
	Use:   "env",
	Short: "Print shell export/unset commands for proxy",
	Long: `Print environment variable commands for current shell proxy setup.

  POSIX (sh/bash/zsh): eval "$(snirect proxy env)"
  Fish:                snirect proxy env --shell fish | source
  PowerShell:          snirect proxy env --shell pwsh | Invoke-Expression
  Windows CMD:         FOR /F "tokens=*" %i IN ('snirect proxy env --shell cmd') DO %i

Pass --unset to emit matching unset commands.`,
	RunE: func(cmd *cobra.Command, args []string) error {
		cfg, _, err := loadAppConfig()
		if err != nil {
			return err
		}
		port := cfg.Server.Port
		if portFlag > 0 {
			port = portFlag
		}

		shell, err := resolveEnvShell(proxyEnvShell)
		if err != nil {
			return err
		}

		addr := fmt.Sprintf("http://127.0.0.1:%d", port)
		out, err := formatProxyEnv(shell, addr, proxyEnvUnset)
		if err != nil {
			return err
		}

		if !proxyEnvUnset {
			probe := probeProxyPortFn(port)
			if probe.err == "" {
				if !probe.occupied {
					fmt.Fprintf(cmd.ErrOrStderr(), "WARNING: Snirect does not appear to be listening on port %d\n", port)
				} else if probe.owner != "" && !looksLikeSnirect(probe.owner) {
					fmt.Fprintf(cmd.ErrOrStderr(), "WARNING: port %d is in use by %q, not snirect\n", port, probe.owner)
				}
			}
		}

		_, err = fmt.Fprint(cmd.OutOrStdout(), out)
		return err
	},
}

func resolveEnvShell(flagVal string) (string, error) {
	sh := strings.ToLower(strings.TrimSpace(flagVal))
	if sh == "" {
		sh = detectDefaultShell()
	}
	switch sh {
	case "sh", "bash", "zsh", "fish", "pwsh", "powershell", "cmd":
		return sh, nil
	default:
		return "", fmt.Errorf("unsupported shell %q: must be one of sh, bash, zsh, fish, pwsh, powershell, cmd", flagVal)
	}
}

func detectDefaultShell() string {
	if runtime.GOOS == "windows" {
		if os.Getenv("PSModulePath") != "" && os.Getenv("PROMPT") == "" {
			return "pwsh"
		}
		return "cmd"
	}
	if s := strings.TrimSpace(os.Getenv("SHELL")); s != "" {
		switch strings.ToLower(filepath.Base(s)) {
		case "fish":
			return "fish"
		case "zsh":
			return "zsh"
		case "bash":
			return "bash"
		}
	}
	return "sh"
}

func formatProxyEnv(shell, addr string, unset bool) (string, error) {
	var b strings.Builder
	switch shell {
	case "sh", "bash", "zsh":
		for _, v := range proxyEnvVars {
			if unset {
				fmt.Fprintf(&b, "unset %s\n", v)
			} else {
				fmt.Fprintf(&b, "export %s=%s\n", v, addr)
			}
		}
	case "fish":
		for _, v := range proxyEnvVars {
			if unset {
				fmt.Fprintf(&b, "set -e %s\n", v)
			} else {
				fmt.Fprintf(&b, "set -gx %s %s\n", v, addr)
			}
		}
	case "pwsh", "powershell":
		for _, v := range proxyEnvVars {
			if unset {
				fmt.Fprintf(&b, "$env:%s = $null\n", v)
			} else {
				fmt.Fprintf(&b, "$env:%s = \"%s\"\n", v, addr)
			}
		}
	case "cmd":
		for _, v := range proxyEnvVars {
			if unset {
				fmt.Fprintf(&b, "set %s=\n", v)
			} else {
				fmt.Fprintf(&b, "set %s=%s\n", v, addr)
			}
		}
	default:
		return "", fmt.Errorf("unsupported shell %q", shell)
	}
	return b.String(), nil
}

func init() {
	proxyOnCmd.Flags().IntVarP(&portFlag, "port", "p", 0, "Override proxy port (0 = use config)")
	proxyOnCmd.Flags().StringVarP(&proxyOnModeFlag, "mode", "m", "", "Proxy mode: pac, global, or none (default: from config)")
	proxyOnCmd.Flags().BoolVar(&proxyOnForceFlag, "force", false, "Enable system proxy even if Snirect is not listening on the configured port")
	proxyEnvCmd.Flags().IntVarP(&portFlag, "port", "p", 0, "Override proxy port (0 = use config)")
	proxyEnvCmd.Flags().BoolVar(&proxyEnvUnset, "unset", false, "Print commands to unset proxy environment variables")
	proxyEnvCmd.Flags().StringVar(&proxyEnvShell, "shell", "", "Target shell format (sh, bash, zsh, fish, pwsh, powershell, cmd)")

	proxyCmd.AddCommand(proxyOnCmd, proxyOffCmd, proxyStatusCmd, proxyEnvCmd)
}
