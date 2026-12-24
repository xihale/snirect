package cli

import (
	"errors"
	"fmt"

	"github.com/spf13/cobra"
	"github.com/xihale/snirect/internal/service"
	"github.com/xihale/snirect/internal/sysproxy"
)

var (
	svcSetProxy      bool
	svcSkipCertCheck bool

	serviceReloadFn = service.Reload
	serviceStatusFn = service.Status
)

var serviceCmd = &cobra.Command{
	Use:   "service",
	Short: "Manage user background service",
}

var serviceInstallCmd = &cobra.Command{
	Use:     "install",
	Aliases: []string{"enable"},
	Short:   "Install and start background service",
	RunE: func(cmd *cobra.Command, args []string) error {
		out := cmd.OutOrStdout()
		errOut := cmd.ErrOrStderr()

		var report sysproxy.TrustReport
		var haveReport bool

		if svcSetProxy && !svcSkipCertCheck {
			_, appDir, err := loadAppConfigFn()
			if err != nil {
				return err
			}
			cp := certPath(appDir)
			report = inspectTrustFn(cp)
			haveReport = true

			if !report.CertExists {
				return fmt.Errorf(
					"root CA certificate not found (%s); refusing to enable system proxy before CA is trusted.\n"+
						"A non-root user background service cannot prompt for sudo to install the CA automatically.\n"+
						"Run 'snirect cert install' first, or pass --skip-cert-check to bypass this check",
					cp,
				)
			}
			if report.System.State != sysproxy.TrustInstalled {
				return fmt.Errorf(
					"root CA is not trusted in the system trust store (%s); refusing to enable system proxy.\n"+
						"A non-root user background service cannot prompt for sudo to install the CA automatically.\n"+
						"Run 'snirect cert install' first, or pass --skip-cert-check to bypass this check",
					cp,
				)
			}
		}

		if err := serviceInstallFn(service.Options{SetProxy: svcSetProxy}); err != nil {
			return err
		}
		fmt.Fprintln(out, "Service installed and started")

		if !haveReport {
			if _, appDir, err := loadAppConfigFn(); err == nil {
				report = inspectTrustFn(certPath(appDir))
				haveReport = true
			}
		}

		if haveReport {
			if !report.CertExists || report.System.State != sysproxy.TrustInstalled {
				fmt.Fprintln(out, "Next: snirect cert install")
			}
			for _, store := range report.UntrustedBrowserStores() {
				detail := ""
				if store.Detail != "" {
					detail = fmt.Sprintf(" (%s)", store.Detail)
				}
				if store.FixHint != "" {
					fmt.Fprintf(errOut, "Warning: %s CA trust is %s%s — run: %s\n", store.Name, store.State, detail, store.FixHint)
				} else {
					fmt.Fprintf(errOut, "Warning: %s CA trust is %s%s\n", store.Name, store.State, detail)
				}
			}
		}
		return nil
	},
}

var serviceUninstallCmd = &cobra.Command{
	Use:     "uninstall",
	Aliases: []string{"remove", "disable"},
	Short:   "Stop and remove background service",
	RunE: func(cmd *cobra.Command, args []string) error {
		if err := service.Uninstall(); err != nil {
			return err
		}
		fmt.Println("Service uninstalled")
		return nil
	},
}

var serviceStartCmd = &cobra.Command{
	Use:   "start",
	Short: "Start background service",
	RunE: func(cmd *cobra.Command, args []string) error {
		if err := service.Start(); err != nil {
			return err
		}
		fmt.Println("Service started")
		return nil
	},
}

var serviceStopCmd = &cobra.Command{
	Use:   "stop",
	Short: "Stop background service",
	RunE: func(cmd *cobra.Command, args []string) error {
		if err := service.Stop(); err != nil {
			return err
		}
		fmt.Println("Service stopped")
		return nil
	},
}

var serviceRestartCmd = &cobra.Command{
	Use:   "restart",
	Short: "Restart background service",
	RunE: func(cmd *cobra.Command, args []string) error {
		if err := service.Restart(); err != nil {
			return err
		}
		fmt.Println("Service restarted")
		return nil
	},
}

var serviceReloadCmd = &cobra.Command{
	Use:   "reload",
	Short: "Reload rules and reset DNS pools in running background service",
	RunE: func(cmd *cobra.Command, args []string) error {
		out := cmd.OutOrStdout()
		err := serviceReloadFn()
		if errors.Is(err, service.ErrReloadUnsupported) {
			_, running, _ := serviceStatusFn()
			if running {
				fmt.Fprintln(out, "Rule and config changes are reloaded automatically by the file watcher on Windows (no POSIX SIGHUP).")
				fmt.Fprintln(out, "Run 'snirect service restart' if you changed server address, port, CA, or proxy mode.")
			} else {
				fmt.Fprintln(out, "Service is not running. Start it with 'snirect service start'; rule changes are reloaded automatically by the file watcher on Windows.")
			}
			return nil
		}
		if err != nil {
			return err
		}
		fmt.Fprintln(out, "Service reloaded")
		return nil
	},
}

var serviceStatusCmd = &cobra.Command{
	Use:   "status",
	Short: "Show background service status",
	Run: func(cmd *cobra.Command, args []string) {
		installed, running, detail := service.Status()
		switch {
		case running:
			fmt.Println("Service: running")
		case installed:
			if detail != "" {
				fmt.Printf("Service: installed (%s)\n", detail)
			} else {
				fmt.Println("Service: installed (stopped)")
			}
		default:
			if detail != "" {
				fmt.Printf("Service: not installed (%s)\n", detail)
			} else {
				fmt.Println("Service: not installed")
			}
		}
	},
}

func init() {
	serviceInstallCmd.Flags().BoolVarP(&svcSetProxy, "set-proxy", "s", false, "Set system proxy on start")
	serviceInstallCmd.Flags().BoolVar(&svcSkipCertCheck, "skip-cert-check", false, "Skip CA trust check before enabling system proxy")

	serviceCmd.AddCommand(
		serviceInstallCmd,
		serviceUninstallCmd,
		serviceStartCmd,
		serviceStopCmd,
		serviceRestartCmd,
		serviceReloadCmd,
		serviceStatusCmd,
		serviceLogsCmd,
	)
}
