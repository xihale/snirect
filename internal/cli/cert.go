package cli

import (
	"errors"
	"fmt"
	"runtime"

	"github.com/spf13/cobra"
	"github.com/xihale/snirect/internal/service"
	"github.com/xihale/snirect/internal/sysproxy"
)

var certFirefox bool

// Package-level seams for deterministic unit tests.
// Nil browser NSS seams fall back to sysproxy defaults so production startup
// avoids redundant store scans and certutil lookups.
var (
	setupCAFn            = service.SetupCA
	loadAppConfigFn      = loadAppConfig
	installSystemCertFn  = sysproxy.InstallCert
	forceInstallCertFn   = sysproxy.ForceInstallCert
	checkSystemCertFn    = sysproxy.CheckCertStatus
	installChromeCertFn  func(string) error
	installFirefoxCertFn func(string) error
	ensureChromeCertFn   func(string) error
	ensureFirefoxCertFn  func(string) error
	hasChromeNSSDBFn     func() bool
	hasFirefoxProfilesFn func() bool
	inspectTrustFn       = sysproxy.InspectTrust
	hasToolFn            func(string) bool
	hasNSSCertutilFn     func() bool
	winFirefoxForkWarnFn = sysproxy.WindowsFirefoxForkWarning
	serviceInstallFn     = service.Install
	cliGOOS              = func() string { return runtime.GOOS }
)

func callHasChromeNSSDB() bool {
	if hasChromeNSSDBFn != nil {
		return hasChromeNSSDBFn()
	}
	return sysproxy.HasChromeNSSDB()
}

func callHasFirefoxProfiles() bool {
	if hasFirefoxProfilesFn != nil {
		return hasFirefoxProfilesFn()
	}
	return sysproxy.HasFirefoxProfiles()
}

func callInstallChromeCert(certPath string) error {
	if installChromeCertFn != nil {
		return installChromeCertFn(certPath)
	}
	return sysproxy.InstallChromeCert(certPath)
}

func callInstallFirefoxCert(certPath string) error {
	if installFirefoxCertFn != nil {
		return installFirefoxCertFn(certPath)
	}
	return sysproxy.InstallFirefoxCert(certPath)
}

func callHasCertutilOverride() (checked bool, available bool) {
	if hasToolFn == nil && hasNSSCertutilFn == nil {
		return false, false
	}
	if hasToolFn != nil && hasToolFn("certutil") {
		return true, true
	}
	if hasNSSCertutilFn != nil && hasNSSCertutilFn() {
		return true, true
	}
	return true, false
}

func certInstallPrivilegeHint(goos string) string {
	switch goos {
	case "linux":
		return "Try running with sudo"
	case "darwin":
		return "Approve the macOS login keychain authorization prompt or install the certificate manually in Keychain Access"
	case "windows":
		return "Ensure certutil is available and your current user account can modify the current-user Root certificate store (no admin privileges required)"
	default:
		return "Ensure you have permission to modify the system trust store"
	}
}

var certCmd = &cobra.Command{
	Use:   "cert",
	Short: "Manage CA certificate",
}

var certInstallCmd = &cobra.Command{
	Use:   "install",
	Short: "Install root CA to system trust store",
	Long: `Install the root CA certificate to the system trust store and detected browser NSS stores.

Platform details:
  Linux:   trust (p11-kit) preferred; falls back to distro anchor dirs via
           update-ca-trust / update-ca-certificates (requires sudo);
           also discovers and updates Chrome/Chromium/Steam NSS stores
           (~/.pki/nssdb, $XDG_DATA_HOME/pki/nssdb, Snap, Flatpak) and Firefox
           profiles (native, Snap, Flatpak) when certutil is available
  macOS:   security add-trusted-cert into user login keychain (prompts for
           keychain authorization); auto-detects Homebrew nss certutil for Firefox
  Windows: certutil -addstore -user Root (current-user store; no admin privileges
           required) and HKCU Firefox ImportEnterpriseRoots policy`,
	RunE: func(cmd *cobra.Command, args []string) error {
		out := cmd.OutOrStdout()

		if err := setupCAFn(); err != nil {
			return fmt.Errorf("initialize CA failed: %w", err)
		}

		_, appDir, err := loadAppConfigOrFallback(cmd.ErrOrStderr())
		if err != nil {
			return err
		}
		p := certPath(appDir)

		installed, err := installSystemCertFn(p)
		if err != nil {
			return fmt.Errorf("install failed: %w\n\n%s", err, certInstallPrivilegeHint(cliGOOS()))
		}
		if installed {
			fmt.Fprintln(out, "System:     installed")
		} else {
			fmt.Fprintln(out, "System:     already installed")
		}

		if cliGOOS() == "linux" {
			if !callHasChromeNSSDB() {
				fmt.Fprintln(out, "Chrome NSS: skipped (database not found)")
			} else if err := callInstallChromeCert(p); err != nil {
				if errors.Is(err, sysproxy.ErrChromeNSSNotFound) {
					fmt.Fprintln(out, "Chrome NSS: skipped (database not found)")
				} else {
					fmt.Fprintf(out, "Chrome NSS: failed (%v)\n", err)
				}
			} else {
				fmt.Fprintln(out, "Chrome NSS: installed")
			}
		}

		if !callHasFirefoxProfiles() {
			if certFirefox {
				return fmt.Errorf("firefox cert install failed: %w", sysproxy.ErrNoFirefoxProfiles)
			}
			fmt.Fprintln(out, "Firefox:    skipped (no profiles found)")
		} else if err := callInstallFirefoxCert(p); err != nil {
			fmt.Fprintf(out, "Firefox:    failed (%v)\n", err)
			if certFirefox {
				return fmt.Errorf("firefox cert install failed: %w", err)
			}
		} else {
			fmt.Fprintln(out, "Firefox:    installed")
			if warn := winFirefoxForkWarnFn(); warn != "" {
				fmt.Fprintf(out, "Warning:    %s\n", warn)
			}
		}

		return nil
	},
}

var certRemoveCmd = &cobra.Command{
	Use:     "uninstall",
	Aliases: []string{"remove"},
	Short:   "Remove root CA from system trust store",
	RunE: func(cmd *cobra.Command, args []string) error {
		_, _, err := loadAppConfigOrFallback(cmd.ErrOrStderr())
		if err != nil {
			return err
		}
		if err := sysproxy.UninstallCert(); err != nil {
			return fmt.Errorf("remove failed: %w\n\nYou may need to remove it manually via system certificate manager", err)
		}

		sysproxy.UninstallChromeCert()

		if err := sysproxy.UninstallFirefoxCert(); err != nil && certFirefox {
			return fmt.Errorf("firefox cert remove failed: %w", err)
		}

		fmt.Fprintln(cmd.OutOrStdout(), "Root CA removed from system trust store")
		return nil
	},
}

var certStatusCmd = &cobra.Command{
	Use:   "status",
	Short: "Check root CA installation status",
	RunE: func(cmd *cobra.Command, args []string) error {
		out := cmd.OutOrStdout()

		_, appDir, err := loadAppConfigOrFallback(cmd.ErrOrStderr())
		if err != nil {
			return err
		}
		p := certPath(appDir)
		report := inspectTrustFn(p)
		if !report.CertExists {
			fmt.Fprintf(out, "Certificate file not found: %s\n", p)
			fmt.Fprintln(out, "Run: snirect cert install")
			return nil
		}

		for _, store := range report.PresentStores() {
			label := store.Name + ":"
			suffix := ""
			if store.Name == "System" {
				suffix = fmt.Sprintf(" (%s)", p)
			} else if store.Detail != "" {
				suffix = fmt.Sprintf(" (%s)", store.Detail)
			}
			switch store.State {
			case sysproxy.TrustInstalled:
				fmt.Fprintf(out, "%-12s %s%s\n", label, store.State, suffix)
			case sysproxy.TrustUnknown:
				detail := ""
				if store.Detail != "" {
					detail = fmt.Sprintf(" (%s)", store.Detail)
				}
				if store.FixHint != "" {
					fmt.Fprintf(out, "%-12s %s%s  → %s\n", label, store.State, detail, store.FixHint)
				} else {
					fmt.Fprintf(out, "%-12s %s%s\n", label, store.State, detail)
				}
			default:
				detail := suffix
				if store.Detail != "" {
					detail = fmt.Sprintf(" (%s)", store.Detail)
				}
				if store.FixHint != "" {
					fmt.Fprintf(out, "%-12s %s%s  → %s\n", label, store.State, detail, store.FixHint)
				} else {
					fmt.Fprintf(out, "%-12s %s%s\n", label, store.State, detail)
				}
			}
			if shouldShowSubStores(store) {
				for _, sub := range store.SubStores {
					subDetail := ""
					if sub.Detail != "" {
						subDetail = fmt.Sprintf(" (%s)", sub.Detail)
					}
					fmt.Fprintf(out, "  - %s: %s%s\n", sub.Name, sub.State, subDetail)
				}
			}
		}
		return nil
	},
}

func shouldShowSubStores(store sysproxy.StoreTrust) bool {
	if len(store.SubStores) == 0 {
		return false
	}
	if len(store.SubStores) > 1 {
		return true
	}
	return store.SubStores[0].Name != "~/.pki/nssdb"
}

func init() {
	certInstallCmd.Flags().BoolVar(&certFirefox, "firefox", false, "Install CA to Firefox profiles")
	certRemoveCmd.Flags().BoolVar(&certFirefox, "firefox", false, "Remove CA from Firefox profiles")

	certCmd.AddCommand(certInstallCmd, certRemoveCmd, certStatusCmd)
	firefoxCertCmd.Hidden = true
	certCmd.AddCommand(firefoxCertCmd)
}
