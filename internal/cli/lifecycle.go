package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	_ "net/http/pprof"
	"os"
	"os/signal"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/xihale/snirect/internal/cert"
	"github.com/xihale/snirect/internal/config"
	"github.com/xihale/snirect/internal/dns"
	"github.com/xihale/snirect/internal/logger"
	"github.com/xihale/snirect/internal/proxy"
	"github.com/xihale/snirect/internal/rules"
	"github.com/xihale/snirect/internal/sysproxy"

	"github.com/spf13/cobra"
)

const defaultStartupRuleSyncTimeout = 15 * time.Second

var (
	// loadActiveRulesFn and newRuleFileWatcherFn are overridden in unit tests.
	loadActiveRulesFn    = loadActiveRules
	newRuleFileWatcherFn = newRuleFileWatcher
)

// ProxyEnv holds a bootstrapped proxy ready to run, shared by the bare
// `snirect` entrypoint via RunProxy. The owner calls Cleanup when done.
type ProxyEnv struct {
	Cfg         *config.Config
	baselineCfg *config.Config
	activeRules *rules.Rules
	AppDir      string
	ConfigPath  string
	certMgr     *cert.CertificateManager
	// resolver is the shared resolver behind both the proxy and the upstream
	// client; closed in Cleanup.
	resolver *dns.Resolver
	Server   proxyServer
	// pacSet / globalProxySet record whether this process programmed the system
	// PAC or global HTTP/HTTPS proxy. Only the main goroutine touches them (set
	// before serving, read in Cleanup after serving ends), so they need no lock.
	pacSet         bool
	globalProxySet bool
}

// Cleanup clears whichever system proxy (PAC or global) this process set, then
// closes the resolver and certificate manager.
func (env *ProxyEnv) Cleanup() {
	if env.pacSet {
		if err := clearSystemPAC(); err != nil {
			logger.Control().Warn("failed to clear system PAC proxy", "error", err)
		}
	}
	if env.globalProxySet {
		if err := clearSystemGlobal(); err != nil {
			logger.Control().Warn("failed to clear system global proxy", "error", err)
		}
	}
	if env.resolver != nil {
		env.resolver.Close()
	}
	if env.certMgr != nil {
		env.certMgr.Close()
	}
	_ = logger.Flush()
}

func (env *ProxyEnv) enableSystemProxy(cmd *cobra.Command, port int) {
	mode := config.ProxyModePAC
	if env.Cfg != nil {
		mode = env.Cfg.Server.EffectiveProxyMode()
	}

	switch mode {
	case config.ProxyModeNone:
		return
	case config.ProxyModeGlobal:
		if err := setSystemGlobal("127.0.0.1", port); err != nil {
			logger.Control().Warn("failed to set system global proxy", "error", err)
			fmt.Fprintf(cmd.ErrOrStderr(), "WARNING: failed to enable system proxy: %v\n", err)
			return
		}
		env.globalProxySet = true
	default:
		if err := setSystemPAC(pacURL("127.0.0.1", port)); err != nil {
			logger.Control().Warn("failed to set system proxy", "error", err)
			fmt.Fprintf(cmd.ErrOrStderr(), "WARNING: failed to enable system proxy: %v\n", err)
			return
		}
		env.pacSet = true
	}
}

// proxyServer is the subset of *proxy.ProxyServer the lifecycle uses. Extracted
// as an interface so tests can substitute a fake.
type proxyServer interface {
	Listen() error
	Serve() error
	Shutdown(ctx context.Context) error
	OnSleep()
	OnWake()
	OnNetworkChange()
	OnReload()
	SwapRules(*rules.Rules)
}

func (env *ProxyEnv) watchedRulePaths(cfg *config.Config) []string {
	if cfg == nil {
		cfg = env.Cfg
	}
	opts := resolveRulesOptions(cfg, env.AppDir)
	paths := make([]string, 0, 5)
	if env.ConfigPath != "" {
		paths = append(paths, env.ConfigPath)
	}
	if opts.UpstreamCachePath != "" {
		paths = append(paths, opts.UpstreamCachePath)
	}
	if opts.CustomFilePath != "" {
		paths = append(paths, opts.CustomFilePath)
	}
	if env.AppDir != "" {
		paths = append(paths,
			config.CustomPACPath(env.AppDir),
			filepath.Join(env.AppDir, config.LegacyPACFileName),
		)
	}
	return paths
}

// ReloadRules re-reads config.toml (when present) and layered rules, then
// atomically swaps them into the running proxy and resolver. Non-rule config
// changes are detected and logged as a warning advising a restart. On any parse
// or validation error, the previous active ruleset is preserved and the error
// is logged and returned.
func (env *ProxyEnv) ReloadRules() ([]string, error) {
	cfg := env.Cfg
	if env.ConfigPath != "" {
		loadedCfg, err := config.LoadConfig(env.ConfigPath)
		if err != nil {
			logger.Control().Warn("failed to reload config; keeping previous active ruleset", "path", env.ConfigPath, "error", err)
			return nil, err
		}
		baseCfg := env.baselineCfg
		if baseCfg == nil {
			baseCfg = env.Cfg
		}
		if unapplied := config.DiffNonRuleFields(baseCfg, loadedCfg); len(unapplied) > 0 {
			logger.Control().Warn("config changes outside [rules] require a restart to take effect",
				"settings", strings.Join(unapplied, ", "),
				"path", env.ConfigPath,
			)
		}
		cfg = loadedCfg
	}

	prevRules := env.activeRules
	if prevRules == nil && env.Server != nil {
		if rs, ok := env.Server.(interface{ Rules() *rules.Rules }); ok {
			prevRules = rs.Rules()
		}
	}

	newRules, err := loadActiveRulesFn(cfg, env.AppDir)
	if err != nil {
		logger.Control().Warn("failed to reload rules; keeping previous active ruleset", "error", err)
		return nil, err
	}

	snap := newRules.Snapshot()
	rulesChanged := prevRules == nil || !rulesSnapshotsEqual(prevRules.Snapshot(), snap)

	env.Server.SwapRules(newRules)
	env.activeRules = newRules
	if rulesChanged {
		logger.Control().Info("reloaded active rules",
			"hosts", len(snap.Hosts),
			"alter_hostname", len(snap.AlterHostname),
			"exclude", len(snap.Exclude),
		)
	} else {
		logger.Control().Info("no rule changes detected; active rules unchanged")
	}
	return env.watchedRulePaths(cfg), nil
}

func rulesSnapshotsEqual(a, b rules.RulesSnapshot) bool {
	if !maps.Equal(a.AlterHostname, b.AlterHostname) {
		return false
	}
	if !maps.Equal(a.Hosts, b.Hosts) {
		return false
	}
	if !maps.Equal(a.IgnoreExpiry, b.IgnoreExpiry) {
		return false
	}
	if !slices.Equal(a.Exclude, b.Exclude) {
		return false
	}
	if len(a.CertVerify) != len(b.CertVerify) {
		return false
	}
	if len(a.CertVerify) > 0 && !reflect.DeepEqual(a.CertVerify, b.CertVerify) {
		return false
	}
	return true
}

// RunOptions configures RunProxy. Today the only option is OnReady; the type
// is kept so callers can grow it without touching RunProxy's signature.
type RunOptions struct {
	OnReady func(port int)
}

// BootstrapProxy performs the shared startup preparation: load config, build
// the resolver + CA + proxy server. It does NOT start serving. On error any
// partial state is cleaned up.
func BootstrapProxy(cmd *cobra.Command) (*ProxyEnv, error) {
	var errOut io.Writer = os.Stderr
	if cmd != nil {
		errOut = cmd.ErrOrStderr()
	}
	cfg, appDir, err := loadAppConfigOrFallback(errOut)
	if err != nil {
		return nil, err
	}
	baseline := cfg.Clone()
	if portFlag > 0 {
		cfg.Server.Port = portFlag
	}

	cd := certDir(appDir)
	if err := os.MkdirAll(cd, 0o700); err != nil {
		return nil, fmt.Errorf("failed to create cert dir: %w", err)
	}

	setupLogging(cfg)
	startPprof()

	r, err := loadActiveRulesFn(cfg, appDir)
	if err != nil {
		logger.Control().Warn("failed to load layered rules; using built-in defaults", "error", err)
	}

	cm, err := cert.NewCertificateManager(certPath(appDir), filepath.Join(cd, "root.key"))
	if err != nil {
		return nil, fmt.Errorf("failed to initialize CA: %w", err)
	}

	installCA(cfg, appDir)

	resolver := dns.NewResolver(cfg, r)
	srv := proxy.NewProxyServer(cfg, r, cm, resolver)

	return &ProxyEnv{
		Cfg:         cfg,
		baselineCfg: &baseline,
		activeRules: r,
		AppDir:      appDir,
		ConfigPath:  resolveConfigPath(appDir),
		certMgr:     cm,
		resolver:    resolver,
		Server:      srv,
	}, nil
}

// RunProxy is the entrypoint for the bare `snirect` command. It bootstraps
// the proxy and blocks until a signal or proxy failure.
func RunProxy(cmd *cobra.Command, opts RunOptions) error {
	env, err := BootstrapProxy(cmd)
	if err != nil {
		return err
	}
	defer env.Cleanup()

	// Bind the listener synchronously: the real port is known here (no race even
	// when Config.Server.Port == 0), so PAC/banner can use it immediately.
	if err := env.Server.Listen(); err != nil {
		return err
	}
	port := env.Cfg.Server.Port

	if shouldSetProxy(cmd, env.Cfg) {
		env.enableSystemProxy(cmd, port)
	}
	if opts.OnReady != nil {
		opts.OnReady(port)
	}

	// Serve in the background; report its outcome on proxyErr.
	proxyErr := make(chan error, 1)
	go func() { proxyErr <- env.Server.Serve() }()

	// Block until a termination signal or proxy failure, while handling
	// SIGHUP reloads and OS sleep/wake/network notifications without restarting
	// the listener or polling on a periodic timer.
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	defer signal.Stop(sig)

	reloadSig := make(chan os.Signal, 1)
	signal.Notify(reloadSig, syscall.SIGHUP)
	defer signal.Stop(reloadSig)

	parentCtx := context.Background()
	if cmd != nil && cmd.Context() != nil {
		parentCtx = cmd.Context()
	}

	watchCtx, watchCancel := context.WithCancel(parentCtx)
	events, closeWatcher := startLifecycleWatcherSafe(watchCtx)

	watcher, watchErr := newRuleFileWatcherFn(env.watchedRulePaths(env.Cfg), defaultRuleWatchDebounce)
	if watchErr != nil {
		logger.Control().Warn("failed to start rule file watcher; automatic hot-reload disabled", "error", watchErr)
	} else {
		defer func() { _ = watcher.Close() }()
	}

	onReload := func() {
		if updatedPaths, err := env.ReloadRules(); err == nil && watcher != nil {
			watcher.UpdatePaths(updatedPaths)
		}
	}

	syncReload := make(chan struct{}, 1)
	var syncWG sync.WaitGroup
	if env.Cfg != nil && env.Cfg.Rules.AutoUpdate {
		cachePath := resolveRulePath(env.AppDir, env.Cfg.Rules.CacheFile, defaultUpstreamCacheFile)
		upstreamURLs := slices.Clone(env.Cfg.Rules.UpstreamURLs)
		seedRules := env.activeRules

		syncWG.Add(1)
		go func() {
			defer syncWG.Done()
			syncCtx, syncCancel := context.WithTimeout(watchCtx, defaultStartupRuleSyncTimeout)
			defer syncCancel()

			client := newRuleSyncClientFn(seedRules)
			if client == nil {
				return
			}
			defer client.CloseIdleConnections()

			res, syncErr := client.SyncToFile(syncCtx, upstreamURLs, cachePath, false)
			if syncErr != nil {
				if watchCtx.Err() == nil {
					logger.Control().Warn("startup upstream rule sync failed; continuing with local rules", "error", syncErr)
				}
				return
			}
			if res.Changed {
				logger.Control().Info("startup upstream rules updated", "source", res.SourceURL, "hosts", res.HostsCount)
				select {
				case syncReload <- struct{}{}:
				default:
				}
			}
		}()
	}

	runErr := runProxyLoopWithSync(env.Server, proxyErr, sig, reloadSig, watcher.Events(), syncReload, parentCtx.Done(), onReload, events, defaultNetworkDebounce, defaultWakeCooldown)

	watchCancel()
	syncWG.Wait()
	closeWatcher()

	// Centralized teardown. Shutdown is a safe no-op on an already-stopped server.
	sctx, scancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer scancel()
	_ = env.Server.Shutdown(sctx)
	return runErr
}

func runProxyLoop(
	srv proxyServer,
	proxyErr <-chan error,
	stopSig <-chan os.Signal,
	reloadSig <-chan os.Signal,
	fileReload <-chan struct{},
	onReload func(),
	events <-chan LifecycleEvent,
	networkDebounce time.Duration,
	wakeCooldown time.Duration,
) error {
	return runProxyLoopWithSync(srv, proxyErr, stopSig, reloadSig, fileReload, nil, nil, onReload, events, networkDebounce, wakeCooldown)
}

func runProxyLoopWithSync(
	srv proxyServer,
	proxyErr <-chan error,
	stopSig <-chan os.Signal,
	reloadSig <-chan os.Signal,
	fileReload <-chan struct{},
	syncReload <-chan struct{},
	stopDone <-chan struct{},
	onReload func(),
	events <-chan LifecycleEvent,
	networkDebounce time.Duration,
	wakeCooldown time.Duration,
) error {
	var netDebounceTimer *time.Timer
	var netDebounceC <-chan time.Time
	var forceNetReset bool
	var asleep bool
	var wakeCooldownUntil time.Time
	stopNetDebounce := func() {
		forceNetReset = false
		if netDebounceTimer != nil {
			netDebounceTimer.Stop()
			netDebounceTimer = nil
			netDebounceC = nil
		}
	}
	isWithinWakeCooldown := func() bool {
		return wakeCooldown > 0 && !wakeCooldownUntil.IsZero() && time.Now().Before(wakeCooldownUntil)
	}
	defer stopNetDebounce()

	var lastFingerprint networkFingerprint
	var hasBaseline bool
	if baseline, err := networkFingerprintFn(); err == nil {
		lastFingerprint = baseline
		hasBaseline = true
		logger.Control().Debug("recorded initial network fingerprint", "fingerprint", baseline.String())
	} else {
		logger.Control().Warn("failed to record initial network fingerprint; network events will fail open", "error", err)
	}

	handleNetworkChange := func(force bool) {
		current, err := networkFingerprintFn()
		if force {
			if err == nil {
				lastFingerprint = current
				hasBaseline = true
			} else {
				hasBaseline = false
			}
			logger.Control().Info("forcing OS network reset after watcher overflow, resetting DNS pools and in-flight dials")
			srv.OnNetworkChange()
			return
		}
		if err != nil {
			hasBaseline = false
			logger.Control().Warn("failed to compute network fingerprint; failing open and resetting network state", "error", err)
			srv.OnNetworkChange()
			return
		}
		if hasBaseline && current.Equal(lastFingerprint) {
			logger.Control().Debug("ignoring OS network event; active route and DNS fingerprint unchanged", "fingerprint", current.String())
			return
		}
		lastFingerprint = current
		hasBaseline = true
		logger.Control().Info("detected OS network change, resetting DNS pools and in-flight dials", "fingerprint", current.String())
		srv.OnNetworkChange()
	}

	scheduleNetworkChange := func(force bool) {
		if force {
			forceNetReset = true
		}
		if networkDebounce <= 0 {
			shouldForce := forceNetReset
			forceNetReset = false
			handleNetworkChange(shouldForce)
			return
		}
		if netDebounceTimer == nil {
			netDebounceTimer = time.NewTimer(networkDebounce)
			netDebounceC = netDebounceTimer.C
		} else {
			netDebounceTimer.Reset(networkDebounce)
		}
	}

	for {
		select {
		case err := <-proxyErr:
			return fmt.Errorf("proxy failed: %w", err)
		case <-stopSig:
			logger.Control().Info("shutting down")
			return nil
		case <-stopDone:
			logger.Control().Info("shutting down")
			return nil
		case <-reloadSig:
			logger.Control().Info("received SIGHUP, reloading rules and resetting DNS pools")
			if onReload != nil {
				onReload()
			}
			srv.OnReload()
		case _, ok := <-fileReload:
			if !ok {
				fileReload = nil
				continue
			}
			logger.Control().Info("detected rule or config file change, checking for rule updates")
			if onReload != nil {
				onReload()
			}
		case _, ok := <-syncReload:
			if !ok {
				syncReload = nil
				continue
			}
			logger.Control().Info("startup upstream rule sync updated cache, reloading rules")
			if onReload != nil {
				onReload()
			}
		case ev, ok := <-events:
			if !ok {
				events = nil
				continue
			}
			switch ev {
			case EventSleep:
				stopNetDebounce()
				asleep = true
				wakeCooldownUntil = time.Time{}
				logger.Control().Info("system preparing for sleep, quiescing DNS pools and in-flight dials")
				srv.OnSleep()
			case EventWake:
				stopNetDebounce()
				asleep = false
				if wakeCooldown > 0 {
					wakeCooldownUntil = time.Now().Add(wakeCooldown)
				} else {
					wakeCooldownUntil = time.Time{}
				}
				logger.Control().Info("system resumed from sleep, resetting DNS pools and in-flight dials")
				srv.OnWake()
			case EventNetworkChange:
				if asleep || isWithinWakeCooldown() {
					stopNetDebounce()
					continue
				}
				scheduleNetworkChange(false)
			case EventNetworkForceReset:
				if asleep || isWithinWakeCooldown() {
					stopNetDebounce()
					continue
				}
				scheduleNetworkChange(true)
			}
		case <-netDebounceC:
			netDebounceTimer = nil
			netDebounceC = nil
			shouldForce := forceNetReset
			forceNetReset = false
			if asleep || isWithinWakeCooldown() {
				continue
			}
			handleNetworkChange(shouldForce)
		}
	}
}

func setupLogging(cfg *config.Config) {
	level := cfg.Log.Level
	if verboseFlag {
		level = "debug"
	} else if logLevel != "" {
		level = logLevel
	}
	logger.SetLevel(level)

	if cfg.Log.File != "" {
		logPath := cfg.Log.File
		if !filepath.IsAbs(logPath) {
			appDir, _ := config.GetAppDataDir()
			logPath = filepath.Join(appDir, logPath)
		}
		if err := logger.SetOutput(logPath); err != nil {
			fmt.Fprintf(os.Stderr, "failed to set log file: %v\n", err)
		} else {
			logger.Control().Info("log file configured", "path", logPath)
		}
	}
}

// startPprof enables the pprof endpoint when SNIRECT_PPROF is set to a
// non-empty value; SNIRECT_PPROF_ADDR overrides the listen address
// (default 127.0.0.1:6060). Debug knobs stay out of the CLI surface.
func startPprof() {
	if os.Getenv("SNIRECT_PPROF") == "" {
		return
	}
	addr := os.Getenv("SNIRECT_PPROF_ADDR")
	if addr == "" {
		addr = "127.0.0.1:6060"
	}
	go func() {
		logger.Control().Info("pprof listening", "addr", addr)
		if err := http.ListenAndServe(addr, nil); err != nil {
			logger.Control().Error("pprof failed", "error", err)
		}
	}()
}

func installCA(cfg *config.Config, appDir string) {
	p := certPath(appDir)
	if cfg.CAInstall == "never" {
		logger.Control().Info("CA auto-install disabled")
		return
	}

	// systemd units have no TTY. sudo then fails with "需要密码" (and run0
	// would stall on polkit). Skip privileged OS trust install; `snirect cert install`
	// is the interactive path. User-owned browser NSS stores can still be updated below.
	if skipPrivilegedCAInstall() {
		installed, err := checkSystemCertFn(p)
		if err != nil || !installed {
			logger.Control().Warn("CA not in system trust store; skipping install under systemd (cannot prompt for sudo). Run once: snirect cert install")
		}
	} else if cfg.CAInstall == "always" {
		installed, err := forceInstallCertFn(p)
		if err != nil {
			logger.Control().Warn("CA install failed", "error", err)
		} else if installed {
			logger.Control().Info("CA reinstalled")
		}
	} else {
		installed, err := installSystemCertFn(p)
		if err != nil {
			logger.Control().Warn("CA install failed", "error", err)
		} else if installed {
			logger.Control().Info("CA installed")
		}
	}

	installBrowserNSSCerts(p, cfg.CAInstall == "always")
}

func installBrowserNSSCerts(p string, force bool) {
	if _, err := os.Stat(p); err != nil {
		return
	}

	var wg sync.WaitGroup
	wg.Add(2)

	go func() {
		defer wg.Done()
		if hasChromeNSSDBFn != nil && !hasChromeNSSDBFn() {
			return
		}
		if checked, avail := callHasCertutilOverride(); checked && !avail {
			logger.Control().Warn("Chrome NSS store detected but certutil is unavailable; skipping Chrome NSS CA install",
				"error", sysproxy.CertutilNotFoundError(), "hint", "snirect cert install")
			return
		}

		var err error
		switch {
		case !force && ensureChromeCertFn != nil:
			err = ensureChromeCertFn(p)
		case installChromeCertFn != nil:
			err = installChromeCertFn(p)
		case force:
			err = sysproxy.InstallChromeCert(p)
		default:
			err = sysproxy.EnsureChromeCert(p)
		}

		switch {
		case err == nil:
			logger.Control().Info("CA installed to Chrome NSS")
		case errors.Is(err, sysproxy.ErrChromeNSSNotFound):
			return
		case errors.Is(err, sysproxy.ErrCertutilNotFound):
			logger.Control().Warn("Chrome NSS store detected but certutil is unavailable; skipping Chrome NSS CA install",
				"error", err, "hint", "snirect cert install")
		default:
			logger.Control().Warn("Chrome NSS CA install failed", "error", err, "hint", "snirect cert install")
		}
	}()

	go func() {
		defer wg.Done()
		if hasFirefoxProfilesFn != nil && !hasFirefoxProfilesFn() {
			return
		}
		if cliGOOS() != "windows" {
			if checked, avail := callHasCertutilOverride(); checked && !avail {
				logger.Control().Warn("Firefox profiles detected but certutil is unavailable; skipping Firefox CA install",
					"error", sysproxy.CertutilNotFoundError(), "hint", "snirect cert install --firefox")
				return
			}
		}

		var err error
		switch {
		case !force && ensureFirefoxCertFn != nil:
			err = ensureFirefoxCertFn(p)
		case installFirefoxCertFn != nil:
			err = installFirefoxCertFn(p)
		case force:
			err = sysproxy.InstallFirefoxCert(p)
		default:
			err = sysproxy.EnsureFirefoxCert(p)
		}

		switch {
		case err == nil:
			logger.Control().Info("CA installed to Firefox profiles")
		case errors.Is(err, sysproxy.ErrNoFirefoxProfiles):
			return
		case errors.Is(err, sysproxy.ErrCertutilNotFound):
			logger.Control().Warn("Firefox profiles detected but certutil is unavailable; skipping Firefox CA install",
				"error", err, "hint", "snirect cert install --firefox")
		default:
			logger.Control().Warn("Firefox NSS CA install failed", "error", err, "hint", "snirect cert install --firefox")
		}
	}()

	wg.Wait()
}

// skipPrivilegedCAInstall is true for a systemd unit that is not root.
// INVOCATION_ID is set by systemd for every unit, including --user services.
func skipPrivilegedCAInstall() bool {
	return os.Getenv("INVOCATION_ID") != "" && os.Geteuid() != 0
}

func shouldSetProxy(cmd *cobra.Command, cfg *config.Config) bool {
	if cmd.Flags().Changed("set-proxy") {
		return setProxy
	}
	return cfg.SetProxy
}
