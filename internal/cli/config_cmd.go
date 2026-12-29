package cli

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/pelletier/go-toml/v2"
	"github.com/spf13/cobra"
	"github.com/xihale/snirect/internal/color"
	"github.com/xihale/snirect/internal/config"
	"github.com/xihale/snirect/internal/logger"
)

var (
	configResetYes       bool
	isInteractiveInputFn = isTerminalReader
	isTerminalOutputFn   = isTerminalWriter
	configResetNowFn     = time.Now
)

func isTerminalReader(r io.Reader) bool {
	f, ok := r.(*os.File)
	if !ok {
		return false
	}
	return color.IsTerminal(f)
}

func isTerminalWriter(w io.Writer) bool {
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	return color.IsTerminal(f)
}

var configCmd = &cobra.Command{
	Use:   "config",
	Short: "Manage configuration",
}

var configShowCmd = &cobra.Command{
	Use:   "show",
	Short: "Print effective TOML configuration",
	RunE: func(cmd *cobra.Command, args []string) error {
		out := cmd.OutOrStdout()
		if !isTerminalOutputFn(out) {
			logger.SetConsoleEnabled(false)
			defer logger.SetConsoleEnabled(true)
		}
		cfg, _, err := loadAppConfig()
		if err != nil {
			return err
		}
		printConfigTo(out, cfg)
		return nil
	},
}

var configPathCmd = &cobra.Command{
	Use:   "path",
	Short: "Print path to config.toml",
	RunE: func(cmd *cobra.Command, args []string) error {
		appDir := ""
		if configFile == "" {
			var err error
			appDir, err = getAppDataDirFn()
			if err != nil {
				return err
			}
		}
		fmt.Fprintln(cmd.OutOrStdout(), resolveConfigPath(appDir))
		return nil
	},
}

var configValidateCmd = &cobra.Command{
	Use:   "validate",
	Short: "Validate config.toml without modifying files",
	Long:  "Load and validate the resolved config.toml (or --config path) for syntax and configuration errors without modifying any files.",
	RunE: func(cmd *cobra.Command, args []string) error {
		appDir := ""
		if configFile == "" {
			var err error
			appDir, err = getAppDataDirFn()
			if err != nil {
				return fmt.Errorf("failed to resolve config path: %w", err)
			}
		}
		targetPath := resolveConfigPath(appDir)

		if _, err := os.Stat(targetPath); err != nil {
			if os.IsNotExist(err) {
				return fmt.Errorf("config file not found: %s\nHint: run 'snirect config reset' to create a default config", targetPath)
			}
			return fmt.Errorf("failed to access config file %s: %w", targetPath, err)
		}

		if _, err := loadConfigFn(targetPath); err != nil {
			return fmt.Errorf("invalid config in %s: %s\nHint: fix the error above or run 'snirect config reset' to restore defaults", targetPath, redactErrorSecrets(err.Error()))
		}

		fmt.Fprintf(cmd.OutOrStdout(), "Configuration is valid: %s\n", targetPath)
		return nil
	},
}

var configResetCmd = &cobra.Command{
	Use:   "reset",
	Short: "Reset configuration to defaults",
	Long:  "Reset config.toml to default values after saving a timestamped backup. PAC scripts are generated dynamically from built-in rules unless a custom override (pac.custom) exists; custom PAC overrides, certificates, and rules are preserved.",
	RunE: func(cmd *cobra.Command, args []string) error {
		out := cmd.OutOrStdout()

		appDir := ""
		if configFile == "" {
			var err error
			appDir, err = config.GetAppDataDir()
			if err != nil {
				return fmt.Errorf("reset failed: %w", err)
			}
		}
		targetPath := resolveConfigPath(appDir)

		if !configResetYes {
			if !isInteractiveInputFn(cmd.InOrStdin()) {
				return fmt.Errorf("refusing to reset %s in non-interactive mode without --yes", targetPath)
			}
			fmt.Fprintf(out, "Reset %s to defaults? A timestamped backup will be saved first. [y/N]: ", targetPath)
			reader := bufio.NewReader(cmd.InOrStdin())
			line, readErr := reader.ReadString('\n')
			if readErr != nil && len(line) == 0 {
				fmt.Fprintln(out, "Configuration reset canceled.")
				return nil
			}
			answer := strings.ToLower(strings.TrimSpace(line))
			if answer != "y" && answer != "yes" {
				fmt.Fprintln(out, "Configuration reset canceled.")
				return nil
			}
		}

		if backupPath, backedUp, err := backupConfigFile(targetPath, configResetNowFn()); err != nil {
			return fmt.Errorf("failed to back up existing config before reset: %w", err)
		} else if backedUp {
			fmt.Fprintf(out, "Backed up existing config to: %s\n", backupPath)
		}

		resetPath, err := config.ResetConfig(targetPath)
		if err != nil {
			return fmt.Errorf("reset failed: %w", err)
		}
		fmt.Fprintf(out, "Configuration reset to defaults: %s\n", resetPath)
		pacDir := appDir
		if pacDir == "" {
			pacDir = filepath.Dir(resetPath)
		}
		customPAC := config.CustomPACPath(pacDir)
		if _, err := os.Stat(customPAC); err == nil {
			fmt.Fprintf(out, "Custom PAC override preserved: %s\n", customPAC)
		}
		return nil
	},
}

func backupConfigFile(cfgPath string, now time.Time) (string, bool, error) {
	data, err := os.ReadFile(cfgPath)
	if errors.Is(err, os.ErrNotExist) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}

	stamp := now.Format("20060102-150405")
	backupPath := cfgPath + ".bak." + stamp
	if _, err := os.Stat(backupPath); err == nil {
		for i := 1; ; i++ {
			candidate := fmt.Sprintf("%s.%d", backupPath, i)
			if _, statErr := os.Stat(candidate); errors.Is(statErr, os.ErrNotExist) {
				backupPath = candidate
				break
			}
		}
	}

	if err := os.WriteFile(backupPath, data, 0o600); err != nil {
		return "", false, err
	}
	return backupPath, true, nil
}

func printConfig(cfg *config.Config) {
	printConfigTo(os.Stdout, cfg)
}

func printConfigTo(w io.Writer, cfg *config.Config) {
	c := color.If
	if isTerminalOutputFn(w) {
		fmt.Fprintf(w, "%s=== Configuration ===%s\n", c(color.Bold)+c(color.Cyan), c(color.Reset))
	}

	safeCfg := *cfg
	if safeCfg.Server.Upstream.Enabled() {
		if redacted := safeCfg.Server.Upstream.RedactedURL(); redacted != "" {
			safeCfg.Server.Upstream.URL = redacted
		}
	}
	if safeCfg.Server.Upstream.Password != "" {
		safeCfg.Server.Upstream.Password = "***"
	}

	data, err := toml.Marshal(&safeCfg)
	if err != nil {
		fmt.Fprintf(w, "(marshal error: %v)\n", err)
		return
	}

	for _, line := range strings.Split(string(data), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			fmt.Fprintln(w)
			continue
		}
		if strings.HasPrefix(trimmed, "[") && strings.HasSuffix(trimmed, "]") {
			fmt.Fprintf(w, "%s%s%s\n", c(color.Yellow), line, c(color.Reset))
		} else if idx := strings.Index(line, "="); idx > 0 {
			fmt.Fprintf(w, "%s%s%s=%s%s%s\n", c(color.Green), line[:idx], c(color.Reset), c(color.Cyan), line[idx+1:], c(color.Reset))
		} else {
			fmt.Fprintln(w, line)
		}
	}
}

func init() {
	configResetCmd.Flags().BoolVarP(&configResetYes, "yes", "y", false, "Skip confirmation prompt")
	configCmd.AddCommand(configShowCmd, configPathCmd, configValidateCmd, configResetCmd)
}
