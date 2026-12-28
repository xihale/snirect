package cli

import (
	"fmt"
	"os"

	"github.com/spf13/cobra"
	"github.com/xihale/snirect/internal/color"
	"github.com/xihale/snirect/internal/logger"
)

var (
	setProxy    bool
	portFlag    int
	configFile  string
	colorFlag   string
	logLevel    string
	verboseFlag bool
)

var rootCmd = &cobra.Command{
	Use:   "snirect",
	Short: "Cross-platform SNI proxy for bypassing censorship",
	Long: `Snirect is a transparent HTTP/HTTPS proxy that modifies SNI
(Server Name Indication) to bypass SNI-based censorship.

Supports: Linux, macOS, Windows`,
	SilenceUsage:  true,
	SilenceErrors: true,
	PersistentPreRunE: func(cmd *cobra.Command, args []string) error {
		mode, err := color.ParseMode(colorFlag)
		if err != nil {
			return fmt.Errorf("invalid --color %q: must be one of auto, always, never", colorFlag)
		}
		color.SetMode(mode)
		return nil
	},
	RunE: func(cmd *cobra.Command, args []string) error {
		return RunProxy(cmd, RunOptions{
			OnReady: func(port int) {
				fmt.Printf("\nSnirect running on port %d\n", port)
				fmt.Printf("  Enable proxy: snirect proxy on\n")
				fmt.Printf("  Shell env:    eval $(snirect proxy env)\n\n")
			},
		})
	},
}

var runCmd = &cobra.Command{
	Use:           "run",
	Aliases:       []string{"serve"},
	Short:         "Run proxy server in the foreground",
	SilenceUsage:  true,
	SilenceErrors: true,
	RunE: func(cmd *cobra.Command, args []string) error {
		return RunProxy(cmd, RunOptions{
			OnReady: func(port int) {
				fmt.Printf("\nSnirect running on port %d\n", port)
				fmt.Printf("  Enable proxy: snirect proxy on\n")
				fmt.Printf("  Shell env:    eval $(snirect proxy env)\n\n")
			},
		})
	},
}

func registerRunFlags(cmd *cobra.Command) {
	cmd.Flags().BoolVarP(&setProxy, "set-proxy", "s", false, "Set system proxy on start")
	cmd.Flags().IntVarP(&portFlag, "port", "p", 0, "Override listen port (0 = use config)")
	cmd.Flags().StringVarP(&logLevel, "log-level", "l", "", "Log level (debug, info, warn, error)")
	cmd.Flags().BoolVarP(&verboseFlag, "verbose", "v", false, "Verbose output (shorthand for --log-level debug)")
}

func init() {
	rootCmd.Version = Version

	rootCmd.PersistentFlags().StringVarP(&configFile, "config", "c", "", "Custom config.toml path")
	rootCmd.PersistentFlags().StringVar(&colorFlag, "color", string(color.ModeAuto), "Color output mode (auto, always, never)")

	registerRunFlags(rootCmd)
	registerRunFlags(runCmd)

	rootCmd.AddCommand(
		runCmd,
		serviceCmd,
		logsCmd,
		certCmd,
		proxyCmd,
		configCmd,
		rulesCmd,
		statusCmd,
		testCmd,
		doctorCmd,
		versionCmd,
		updateCmd,
		completionCmd,
	)
}

func Execute() {
	if err := rootCmd.Execute(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		_ = logger.Close()
		os.Exit(1)
	}
	_ = logger.Close()
}
