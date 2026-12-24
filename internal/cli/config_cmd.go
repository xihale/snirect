package cli

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/pelletier/go-toml/v2"
	"github.com/spf13/cobra"
	"github.com/xihale/snirect/internal/color"
	"github.com/xihale/snirect/internal/config"
)

var configCmd = &cobra.Command{
	Use:   "config",
	Short: "Manage configuration",
}

var configShowCmd = &cobra.Command{
	Use:   "show",
	Short: "Print effective TOML configuration",
	RunE: func(cmd *cobra.Command, args []string) error {
		cfg, _, err := loadAppConfig()
		if err != nil {
			return err
		}
		printConfig(cfg)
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
			appDir, err = config.GetAppDataDir()
			if err != nil {
				return err
			}
		}
		fmt.Fprintln(cmd.OutOrStdout(), resolveConfigPath(appDir))
		return nil
	},
}

var configResetCmd = &cobra.Command{
	Use:   "reset",
	Short: "Reset configuration to defaults",
	Long:  "Reset config.toml to default values. PAC scripts are generated dynamically from built-in rules unless a custom override (pac.custom) exists; custom PAC overrides, certificates, and rules are preserved.",
	RunE: func(cmd *cobra.Command, args []string) error {
		appDir := ""
		if configFile == "" {
			var err error
			appDir, err = config.GetAppDataDir()
			if err != nil {
				return fmt.Errorf("reset failed: %w", err)
			}
		}
		targetPath := resolveConfigPath(appDir)
		resetPath, err := config.ResetConfig(targetPath)
		if err != nil {
			return fmt.Errorf("reset failed: %w", err)
		}
		fmt.Fprintf(cmd.OutOrStdout(), "Configuration reset to defaults: %s\n", resetPath)
		pacDir := appDir
		if pacDir == "" {
			pacDir = filepath.Dir(resetPath)
		}
		customPAC := config.CustomPACPath(pacDir)
		if _, err := os.Stat(customPAC); err == nil {
			fmt.Fprintf(cmd.OutOrStdout(), "Custom PAC override preserved: %s\n", customPAC)
		}
		return nil
	},
}

func printConfig(cfg *config.Config) {
	c := color.If
	fmt.Printf("%s=== Configuration ===%s\n", c(color.Bold)+c(color.Cyan), c(color.Reset))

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
		fmt.Printf("(marshal error: %v)\n", err)
		return
	}

	for _, line := range strings.Split(string(data), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			fmt.Println()
			continue
		}
		if strings.HasPrefix(trimmed, "[") && strings.HasSuffix(trimmed, "]") {
			fmt.Printf("%s%s%s\n", c(color.Yellow), line, c(color.Reset))
		} else if idx := strings.Index(line, "="); idx > 0 {
			fmt.Printf("%s%s%s=%s%s%s\n", c(color.Green), line[:idx], c(color.Reset), c(color.Cyan), line[idx+1:], c(color.Reset))
		} else {
			fmt.Println(line)
		}
	}
}

func init() {
	configCmd.AddCommand(configShowCmd, configPathCmd, configResetCmd)
}
