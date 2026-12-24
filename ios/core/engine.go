package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/xihale/snirect/internal/cert"
	"github.com/xihale/snirect/internal/config"
	coredns "github.com/xihale/snirect/internal/dns"
	"github.com/xihale/snirect/internal/keepalive"
	"github.com/xihale/snirect/internal/logger"
	"github.com/xihale/snirect/internal/proxy"
	"github.com/xihale/snirect/internal/rules"
	"github.com/xihale/snirect/internal/update"
)

const (
	iosMemoryLimitBytes = 24 << 20 // 24 MiB soft cap under iOS 50 MiB NEPacketTunnelProvider jetsam limit
	iosGCPercent        = 50
	iosDNSCacheSize     = 512
	iosMaxConns         = 64
	iosBufferSize       = 16384
	iosCertCacheSize    = 128
	iosSessionCacheSize = 128
	iosIdleTimeout      = 60 * time.Second
	iosDialTimeoutSec   = 15
	iosDNSTimeoutSec    = 5
	certServerTTL       = 5 * time.Minute
)

var memoryTuneOnce sync.Once

func applyMemoryTuning() {
	memoryTuneOnce.Do(func() {
		debug.SetMemoryLimit(iosMemoryLimitBytes)
		debug.SetGCPercent(iosGCPercent)
	})
}

// iosConfig is the optional JSON payload passed to SnirectStartProxy.
type iosConfig struct {
	Nameservers     []string `json:"nameservers"`
	BootstrapDNS    []string `json:"bootstrap_dns"`
	CheckHostname   string   `json:"check_hostname"`
	IPv6            bool     `json:"ipv6"`
	LogLevel        string   `json:"log_level"`
	Port            int      `json:"port"`
	MaxConns        int      `json:"max_connections"`
	DNSCacheSize    int      `json:"dns_cache_size"`
	BufferSize      int      `json:"buffer_size"`
	CustomRulesPath string   `json:"custom_rules_path,omitempty"`
	CustomRulesJSON string   `json:"custom_rules_json,omitempty"`
	ExcludeDomains  []string `json:"exclude_domains,omitempty"`
	RuleUpdateURLs  []string `json:"rule_update_urls,omitempty"`
}

type iosRuleReloadConfig struct {
	CustomRulesPath *string  `json:"custom_rules_path,omitempty"`
	CustomRulesJSON *string  `json:"custom_rules_json,omitempty"`
	ExcludeDomains  []string `json:"exclude_domains,omitempty"`
	RuleUpdateURLs  []string `json:"rule_update_urls,omitempty"`
}

type ruleReloadResponse struct {
	OK           bool     `json:"ok"`
	MatchDomains []string `json:"match_domains,omitempty"`
	Error        string   `json:"error,omitempty"`
}

type ruleSyncResponse struct {
	OK           bool     `json:"ok"`
	SourceURL    string   `json:"source_url,omitempty"`
	HostsCount   int      `json:"hosts_count,omitempty"`
	AlterCount   int      `json:"alter_count,omitempty"`
	Changed      bool     `json:"changed,omitempty"`
	MatchDomains []string `json:"match_domains,omitempty"`
	Error        string   `json:"error,omitempty"`
}

type startProxyResponse struct {
	OK           bool     `json:"ok"`
	Port         int      `json:"port,omitempty"`
	Addr         string   `json:"addr,omitempty"`
	MatchDomains []string `json:"match_domains,omitempty"`
	Error        string   `json:"error,omitempty"`
}

type simpleResponse struct {
	OK    bool   `json:"ok"`
	Error string `json:"error,omitempty"`
}

type statusResponse struct {
	Running       bool   `json:"running"`
	Port          int    `json:"port"`
	Addr          string `json:"addr"`
	UptimeSec     int64  `json:"uptime_sec"`
	StartedAtUnix int64  `json:"started_at_unix"`
	LastError     string `json:"last_error"`
}

type certServerResponse struct {
	OK    bool   `json:"ok"`
	URL   string `json:"url,omitempty"`
	Error string `json:"error,omitempty"`
}

type checkUpdateResponse struct {
	HasUpdate     bool   `json:"has_update"`
	LatestVersion string `json:"latest_version"`
	ReleaseURL    string `json:"release_url"`
	Error         string `json:"error"`
}

type coreEngine struct {
	mu           sync.Mutex
	dataDir      string
	running      bool
	port         int
	addr         string
	matchDomains []string
	startedAt    time.Time
	lastError    string

	proxyServer *proxy.ProxyServer
	resolver    *coredns.Resolver
	ca          *cert.CertificateManager
	rules       *rules.Rules
	serveDone   chan struct{}

	customRulesPath string
	customRulesJSON string
	excludeDomains  []string
	ruleUpdateURLs  []string

	certServer      *http.Server
	certServerTimer *time.Timer
	certServerURL   string

	newUpdateClient   func() *update.Client                     // optional override for tests
	newRuleSyncClient func(*rules.Rules) *update.RuleSyncClient // optional override for tests
	loadRules         func() (*rules.Rules, error)              // optional override for tests
	hookDomains       func() []string                           // optional override for tests
	freeOSMemory      func()                                    // optional override for tests; defaults to debug.FreeOSMemory
}

var defaultEngine = &coreEngine{}

func (e *coreEngine) setDataDir(dir string) {
	dir = strings.TrimSpace(dir)
	e.mu.Lock()
	e.dataDir = dir
	e.mu.Unlock()
	globalLogSink.setDataDir(dir)
}

func (e *coreEngine) resolvedDataDirLocked() string {
	if e.dataDir != "" {
		return e.dataDir
	}
	return filepath.Join(os.TempDir(), "snirect-ios")
}

func (e *coreEngine) buildCoreConfig(rawJSON string) (*config.Config, error) {
	var ic iosConfig
	if trimmed := strings.TrimSpace(rawJSON); trimmed != "" {
		if err := json.Unmarshal([]byte(trimmed), &ic); err != nil {
			return nil, fmt.Errorf("invalid config JSON: %w", err)
		}
	}

	if ic.LogLevel != "" {
		logger.SetLevel(ic.LogLevel)
	}

	nameservers := ic.Nameservers
	if len(nameservers) == 0 {
		nameservers = append([]string(nil), config.PreparsedDefaultConfig.DNS.Nameserver...)
	}
	bootstrap := ic.BootstrapDNS
	if len(bootstrap) == 0 {
		bootstrap = append([]string(nil), config.PreparsedDefaultConfig.DNS.BootstrapDNS...)
	}

	checkHostname := strings.ToLower(strings.TrimSpace(ic.CheckHostname))
	switch checkHostname {
	case "", "loose":
		checkHostname = "loose"
	case "off", "strict":
	default:
		return nil, fmt.Errorf("invalid check_hostname %q: must be off, loose, or strict", ic.CheckHostname)
	}

	maxConns := ic.MaxConns
	if maxConns <= 0 {
		maxConns = iosMaxConns
	}
	dnsCacheSize := ic.DNSCacheSize
	if dnsCacheSize <= 0 {
		dnsCacheSize = iosDNSCacheSize
	}
	bufSize := ic.BufferSize
	if bufSize <= 0 {
		bufSize = iosBufferSize
	}

	port := ic.Port
	if port < 0 || port > 65535 {
		return nil, fmt.Errorf("invalid port %d", port)
	}

	return &config.Config{
		CheckHostname: checkHostname,
		IPv6:          ic.IPv6,
		DNS: config.DNSConfig{
			Nameserver:   nameservers,
			BootstrapDNS: bootstrap,
		},
		Timeout: config.TimeoutConfig{
			Dial: iosDialTimeoutSec,
			DNS:  iosDNSTimeoutSec,
		},
		Limit: config.LimitConfig{
			MaxConns:     maxConns,
			DNSCacheSize: dnsCacheSize,
		},
		Preference: config.PreferenceConfig{
			Mode: config.IPPreferenceStandard,
		},
		Server: config.ServerConfig{
			Address:    "127.0.0.1",
			Port:       port,
			PACHost:    "127.0.0.1",
			BufferSize: bufSize,
		},
	}, nil
}

// buildMatchDomains combines the minimized suffix and exact host lists from
// Rules.ExportDomains with any built-in site hook domains not already covered
// by a rule suffix. Empty entries and bare IP literals are excluded because
// NEProxySettings.matchDomains matches domain suffixes.
func buildMatchDomains(loadedRules *rules.Rules, hookDomains []string) []string {
	normalizeDomain := func(raw string) string {
		d := strings.ToLower(strings.TrimSpace(strings.TrimSuffix(raw, ".")))
		switch {
		case strings.HasPrefix(d, "*."):
			d = d[2:]
		case strings.HasPrefix(d, "*"):
			d = d[1:]
		}
		if d == "" || net.ParseIP(d) != nil {
			return ""
		}
		return d
	}

	var suffixes, exacts []string
	if loadedRules != nil {
		suffixes, exacts = loadedRules.ExportDomains()
	}

	domainSet := make(map[string]struct{}, len(suffixes)+len(exacts)+len(hookDomains))
	suffixSet := make(map[string]struct{}, len(suffixes))

	for _, raw := range suffixes {
		if d := normalizeDomain(raw); d != "" {
			suffixSet[d] = struct{}{}
			domainSet[d] = struct{}{}
		}
	}
	for _, raw := range exacts {
		if d := normalizeDomain(raw); d != "" {
			domainSet[d] = struct{}{}
		}
	}
	for _, raw := range hookDomains {
		d := normalizeDomain(raw)
		if d == "" {
			continue
		}
		covered := false
		for s := range suffixSet {
			if d == s || strings.HasSuffix(d, "."+s) {
				covered = true
				break
			}
		}
		if !covered {
			domainSet[d] = struct{}{}
		}
	}

	out := make([]string, 0, len(domainSet))
	for d := range domainSet {
		out = append(out, d)
	}
	sort.Strings(out)
	return out
}

func (e *coreEngine) startProxy(configJSON string) string {
	installLogSink()
	applyMemoryTuning()

	e.mu.Lock()
	if e.running {
		port := e.port
		addr := e.addr
		matchDomains := append([]string(nil), e.matchDomains...)
		e.mu.Unlock()
		return mustMarshalJSON(startProxyResponse{
			OK:           true,
			Port:         port,
			Addr:         addr,
			MatchDomains: matchDomains,
		})
	}
	dataDir := e.resolvedDataDirLocked()
	e.mu.Unlock()

	fail := func(err error) string {
		msg := err.Error()
		e.mu.Lock()
		e.lastError = msg
		e.mu.Unlock()
		logger.Control().Error("iOS proxy start failed", "error", msg)
		return mustMarshalJSON(startProxyResponse{OK: false, Error: msg})
	}

	coreCfg, err := e.buildCoreConfig(configJSON)
	if err != nil {
		return fail(err)
	}

	var parsedIC iosConfig
	if trimmed := strings.TrimSpace(configJSON); trimmed != "" {
		_ = json.Unmarshal([]byte(trimmed), &parsedIC)
	}

	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return fail(fmt.Errorf("create data dir: %w", err))
	}

	var loadedRules *rules.Rules
	if e.loadRules != nil {
		loadedRules, err = e.loadRules()
		if err != nil {
			return fail(fmt.Errorf("load rules: %w", err))
		}
	} else {
		ruleOpts := e.buildRuleLoadOptions(dataDir, parsedIC.CustomRulesPath, parsedIC.CustomRulesJSON, parsedIC.ExcludeDomains)
		loadedRules, err = rules.LoadLayered(ruleOpts)
		if err != nil {
			logger.Control().Warn("iOS layered rules load failed; falling back to built-in rules", "error", err)
			loadedRules, err = rules.LoadRules()
			if err != nil {
				return fail(fmt.Errorf("load built-in rules: %w", err))
			}
		}
	}

	hookDomainsFn := e.hookDomains
	if hookDomainsFn == nil {
		hookDomainsFn = proxy.HookDomains
	}
	matchDomains := buildMatchDomains(loadedRules, hookDomainsFn())
	if len(matchDomains) == 0 {
		return fail(errors.New("exported match domain list is empty"))
	}

	resolver := coredns.NewResolver(coreCfg, loadedRules)
	if resolver.Backend() == nil {
		_ = resolver.Close()
		return fail(fmt.Errorf("no usable DNS upstreams configured"))
	}

	caCertPath := filepath.Join(dataDir, "ca.crt")
	caKeyPath := filepath.Join(dataDir, "ca.key")
	ca, err := cert.NewCertificateManager(caCertPath, caKeyPath)
	if err != nil {
		_ = resolver.Close()
		return fail(fmt.Errorf("initialize CA: %w", err))
	}
	ca.SetMaxCacheSize(iosCertCacheSize)

	ps := proxy.NewProxyServer(coreCfg, loadedRules, ca, resolver)
	ps.SetOutboundDialer(keepalive.NewNoKeepAliveDialer(iosDialTimeoutSec * time.Second))
	ps.SetSessionCacheSize(iosSessionCacheSize)
	ps.SetIdleTimeout(iosIdleTimeout)
	if err := ps.Listen(); err != nil {
		_ = ca.Close()
		_ = resolver.Close()
		return fail(fmt.Errorf("proxy listen: %w", err))
	}

	port := coreCfg.Server.Port
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	done := make(chan struct{})

	e.mu.Lock()
	if e.running {
		// Another concurrent caller won the race; tear down our newly bound instance.
		existingPort := e.port
		existingAddr := e.addr
		existingDomains := append([]string(nil), e.matchDomains...)
		e.mu.Unlock()
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		_ = ps.Shutdown(ctx)
		cancel()
		_ = ca.Close()
		_ = resolver.Close()
		return mustMarshalJSON(startProxyResponse{
			OK:           true,
			Port:         existingPort,
			Addr:         existingAddr,
			MatchDomains: existingDomains,
		})
	}
	e.proxyServer = ps
	e.resolver = resolver
	e.ca = ca
	e.rules = loadedRules
	e.customRulesPath = parsedIC.CustomRulesPath
	e.customRulesJSON = parsedIC.CustomRulesJSON
	e.excludeDomains = append([]string(nil), parsedIC.ExcludeDomains...)
	e.ruleUpdateURLs = append([]string(nil), parsedIC.RuleUpdateURLs...)
	e.serveDone = done
	e.running = true
	e.port = port
	e.addr = addr
	e.matchDomains = append([]string(nil), matchDomains...)
	e.startedAt = time.Now()
	e.lastError = ""
	e.mu.Unlock()

	logger.Control().Info("iOS proxy started", "addr", addr, "match_domains", len(matchDomains))

	go func() {
		defer close(done)
		err := ps.Serve()
		if err != nil {
			logger.Control().Error("iOS proxy serve exited with error", "error", err)
			e.mu.Lock()
			if e.proxyServer == ps {
				e.lastError = err.Error()
				e.running = false
			}
			e.mu.Unlock()
		}
	}()

	return mustMarshalJSON(startProxyResponse{
		OK:           true,
		Port:         port,
		Addr:         addr,
		MatchDomains: matchDomains,
	})
}

func (e *coreEngine) stopProxy() string {
	e.mu.Lock()
	ps := e.proxyServer
	resolver := e.resolver
	ca := e.ca
	done := e.serveDone
	if !e.running && ps == nil {
		e.mu.Unlock()
		return mustMarshalJSON(simpleResponse{OK: true})
	}
	e.proxyServer = nil
	e.resolver = nil
	e.ca = nil
	e.rules = nil
	e.serveDone = nil
	e.running = false
	e.port = 0
	e.addr = ""
	e.matchDomains = nil
	e.startedAt = time.Time{}
	e.mu.Unlock()

	var errs []string
	if ps != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		if err := ps.Shutdown(ctx); err != nil {
			errs = append(errs, err.Error())
		}
		cancel()
	}
	if done != nil {
		select {
		case <-done:
		case <-time.After(3 * time.Second):
		}
	}
	if resolver != nil {
		if err := resolver.Close(); err != nil {
			errs = append(errs, err.Error())
		}
	}
	if ca != nil {
		if err := ca.Close(); err != nil {
			errs = append(errs, err.Error())
		}
	}

	if len(errs) > 0 {
		msg := strings.Join(errs, "; ")
		e.mu.Lock()
		e.lastError = msg
		e.mu.Unlock()
		logger.Control().Error("iOS proxy stop error", "error", msg)
		globalLogSink.close()
		return mustMarshalJSON(simpleResponse{OK: false, Error: msg})
	}

	logger.Control().Info("iOS proxy stopped")
	globalLogSink.close()
	return mustMarshalJSON(simpleResponse{OK: true})
}

func (e *coreEngine) onSleep() {
	e.mu.Lock()
	ps := e.proxyServer
	freeOSMemory := e.freeOSMemory
	e.mu.Unlock()
	if ps == nil {
		return
	}
	logger.Control().Debug("iOS proxy sleep quiesce")
	ps.OnSleep()
	if freeOSMemory == nil {
		freeOSMemory = debug.FreeOSMemory
	}
	freeOSMemory()
}

func (e *coreEngine) onWake() {
	e.mu.Lock()
	ps := e.proxyServer
	e.mu.Unlock()
	if ps == nil {
		return
	}
	logger.Control().Debug("iOS proxy wake reset")
	ps.OnWake()
}

func (e *coreEngine) onNetworkChange() {
	e.mu.Lock()
	ps := e.proxyServer
	e.mu.Unlock()
	if ps == nil {
		return
	}
	logger.Control().Debug("iOS proxy network change reset")
	ps.OnNetworkChange()
}

func (e *coreEngine) loadCACertPEM() ([]byte, error) {
	e.mu.Lock()
	if e.ca != nil {
		pemBytes := e.ca.GetRootCACertPEM()
		e.mu.Unlock()
		return pemBytes, nil
	}
	dataDir := e.resolvedDataDirLocked()
	e.mu.Unlock()

	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return nil, fmt.Errorf("create data dir: %w", err)
	}
	ca, err := cert.NewCertificateManager(
		filepath.Join(dataDir, "ca.crt"),
		filepath.Join(dataDir, "ca.key"),
	)
	if err != nil {
		return nil, err
	}
	defer func() { _ = ca.Close() }()
	return ca.GetRootCACertPEM(), nil
}

func (e *coreEngine) getCACertPEM() string {
	pemBytes, err := e.loadCACertPEM()
	if err != nil {
		e.mu.Lock()
		e.lastError = err.Error()
		e.mu.Unlock()
		logger.System().Error("get CA cert PEM failed", "error", err)
		return ""
	}
	return string(pemBytes)
}

func (e *coreEngine) getStatus() string {
	e.mu.Lock()
	resp := statusResponse{
		Running:   e.running,
		Port:      e.port,
		Addr:      e.addr,
		LastError: e.lastError,
	}
	if e.running && !e.startedAt.IsZero() {
		resp.UptimeSec = int64(time.Since(e.startedAt).Seconds())
		resp.StartedAtUnix = e.startedAt.Unix()
	}
	e.mu.Unlock()
	return mustMarshalJSON(resp)
}

func (e *coreEngine) getLogs(maxLines int) string {
	return globalLogSink.getLogs(maxLines)
}

func (e *coreEngine) getLogsSince(afterSeq uint64, maxLines int) string {
	return globalLogSink.getLogsSince(afterSeq, maxLines)
}

func (e *coreEngine) clearLogs() {
	globalLogSink.clear()
}

func (e *coreEngine) flushLogs() {
	globalLogSink.flush()
}

func (e *coreEngine) checkUpdate(currentVersion string) string {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	clientFactory := e.newUpdateClient
	if clientFactory == nil {
		clientFactory = update.New
	}
	info, err := clientFactory().Check(ctx, strings.TrimSpace(currentVersion), "ios", runtime.GOARCH)
	if err != nil {
		return mustMarshalJSON(checkUpdateResponse{
			HasUpdate: false,
			Error:     err.Error(),
		})
	}
	return mustMarshalJSON(checkUpdateResponse{
		HasUpdate:     info.Newer,
		LatestVersion: info.Latest,
		ReleaseURL:    info.URL,
		Error:         "",
	})
}

func (e *coreEngine) startCertServer() string {
	installLogSink()

	pemBytes, err := e.loadCACertPEM()
	if err != nil {
		return mustMarshalJSON(certServerResponse{OK: false, Error: err.Error()})
	}
	mobileConfig, err := buildMobileConfig(pemBytes)
	if err != nil {
		return mustMarshalJSON(certServerResponse{OK: false, Error: err.Error()})
	}

	// Stop any existing cert server first.
	e.stopCertServerInternal(nil)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return mustMarshalJSON(certServerResponse{OK: false, Error: fmt.Errorf("listen cert server: %w", err).Error()})
	}

	port := ln.Addr().(*net.TCPAddr).Port
	url := fmt.Sprintf("http://127.0.0.1:%d/snirect.mobileconfig", port)
	payload := []byte(mobileConfig)

	mux := http.NewServeMux()
	serveProfile := func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "application/x-apple-aspen-config")
		w.Header().Set("Content-Disposition", `attachment; filename="SnirectRootCA.mobileconfig"`)
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusOK)
		if r.Method == http.MethodGet {
			_, _ = w.Write(payload)
		}
	}
	mux.HandleFunc("/snirect.mobileconfig", serveProfile)
	mux.HandleFunc("/snirect-ca.mobileconfig", serveProfile)

	srv := &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
	}

	timer := time.AfterFunc(certServerTTL, func() {
		e.stopCertServerInternal(srv)
	})

	e.mu.Lock()
	e.certServer = srv
	e.certServerTimer = timer
	e.certServerURL = url
	e.mu.Unlock()

	logger.System().Info("iOS cert server started", "url", url)

	go func() {
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			logger.System().Error("iOS cert server exited", "error", err)
		}
	}()

	return mustMarshalJSON(certServerResponse{OK: true, URL: url})
}

func (e *coreEngine) stopCertServerInternal(onlyIf *http.Server) {
	e.mu.Lock()
	if onlyIf != nil && e.certServer != onlyIf {
		e.mu.Unlock()
		return
	}
	srv := e.certServer
	timer := e.certServerTimer
	e.certServer = nil
	e.certServerTimer = nil
	e.certServerURL = ""
	e.mu.Unlock()

	if timer != nil {
		timer.Stop()
	}
	if srv != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		_ = srv.Shutdown(ctx)
		cancel()
		logger.System().Info("iOS cert server stopped")
	}
}

func (e *coreEngine) stopCertServer() string {
	e.stopCertServerInternal(nil)
	return mustMarshalJSON(simpleResponse{OK: true})
}

const iosUpstreamCacheFile = "rules_upstream.json"

func (e *coreEngine) resolveRulePath(dataDir, p string) string {
	p = strings.TrimSpace(p)
	if p == "" || filepath.IsAbs(p) {
		return p
	}
	return filepath.Join(dataDir, p)
}

func (e *coreEngine) buildRuleLoadOptions(dataDir, customPath, customJSON string, excludes []string) rules.LoadOptions {
	return rules.LoadOptions{
		UpstreamCachePath: filepath.Join(dataDir, iosUpstreamCacheFile),
		CustomFilePath:    e.resolveRulePath(dataDir, customPath),
		CustomJSON:        customJSON,
		Exclude:           excludes,
	}
}

func (e *coreEngine) reloadRules(configJSON string) string {
	e.mu.Lock()
	dataDir := e.resolvedDataDirLocked()
	customPath := e.customRulesPath
	customJSON := e.customRulesJSON
	excludes := append([]string(nil), e.excludeDomains...)
	updateURLs := append([]string(nil), e.ruleUpdateURLs...)
	activeRules := e.rules
	hookDomainsFn := e.hookDomains
	e.mu.Unlock()

	if trimmed := strings.TrimSpace(configJSON); trimmed != "" {
		var payload iosRuleReloadConfig
		if err := json.Unmarshal([]byte(trimmed), &payload); err != nil {
			return mustMarshalJSON(ruleReloadResponse{OK: false, Error: fmt.Sprintf("invalid reload rules JSON: %v", err)})
		}
		if payload.CustomRulesPath != nil {
			customPath = *payload.CustomRulesPath
		}
		if payload.CustomRulesJSON != nil {
			customJSON = *payload.CustomRulesJSON
		}
		if payload.ExcludeDomains != nil {
			excludes = append([]string(nil), payload.ExcludeDomains...)
		}
		if payload.RuleUpdateURLs != nil {
			updateURLs = append([]string(nil), payload.RuleUpdateURLs...)
		}
	}

	opts := e.buildRuleLoadOptions(dataDir, customPath, customJSON, excludes)
	next, err := rules.LoadLayered(opts)
	if err != nil {
		return mustMarshalJSON(ruleReloadResponse{OK: false, Error: err.Error()})
	}

	if hookDomainsFn == nil {
		hookDomainsFn = proxy.HookDomains
	}
	matchDomains := buildMatchDomains(next, hookDomainsFn())
	if len(matchDomains) == 0 {
		return mustMarshalJSON(ruleReloadResponse{OK: false, Error: "exported match domain list is empty"})
	}

	if activeRules != nil {
		activeRules.Reload(next)
	}

	e.mu.Lock()
	e.customRulesPath = customPath
	e.customRulesJSON = customJSON
	e.excludeDomains = excludes
	e.ruleUpdateURLs = updateURLs
	e.matchDomains = matchDomains
	e.mu.Unlock()

	// Release temporary parse buffers promptly to stay well under iOS's 24 MiB cap.
	runtime.GC()

	logger.Control().Info("iOS rules reloaded", "match_domains", len(matchDomains))
	return mustMarshalJSON(ruleReloadResponse{OK: true, MatchDomains: matchDomains})
}

func (e *coreEngine) syncRules(urlsJSON string) string {
	var urls []string
	if trimmed := strings.TrimSpace(urlsJSON); trimmed != "" {
		if err := json.Unmarshal([]byte(trimmed), &urls); err != nil {
			return mustMarshalJSON(ruleSyncResponse{OK: false, Error: fmt.Sprintf("invalid rule URLs JSON: %v", err)})
		}
	}

	e.mu.Lock()
	dataDir := e.resolvedDataDirLocked()
	activeRules := e.rules
	if len(urls) == 0 {
		urls = append([]string(nil), e.ruleUpdateURLs...)
	}
	clientFactory := e.newRuleSyncClient
	e.mu.Unlock()

	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return mustMarshalJSON(ruleSyncResponse{OK: false, Error: fmt.Errorf("create data dir: %w", err).Error()})
	}

	if clientFactory == nil {
		clientFactory = func(r *rules.Rules) *update.RuleSyncClient {
			return update.NewRuleSyncClient(r, nil)
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()

	cachePath := filepath.Join(dataDir, iosUpstreamCacheFile)
	res, err := clientFactory(activeRules).SyncToFile(ctx, urls, cachePath, false)
	if err != nil {
		return mustMarshalJSON(ruleSyncResponse{OK: false, Error: err.Error()})
	}

	// Hot-reload active ruleset in-place if running.
	var rr ruleReloadResponse
	if err := json.Unmarshal([]byte(e.reloadRules("")), &rr); err != nil {
		return mustMarshalJSON(ruleSyncResponse{OK: false, Error: fmt.Sprintf("parse reload response: %v", err)})
	}
	if !rr.OK {
		return mustMarshalJSON(ruleSyncResponse{OK: false, Error: rr.Error})
	}

	logger.Control().Info("iOS upstream rules synced", "source", res.SourceURL, "hosts", res.HostsCount)
	return mustMarshalJSON(ruleSyncResponse{
		OK:           true,
		SourceURL:    res.SourceURL,
		HostsCount:   res.HostsCount,
		AlterCount:   res.AlterCount,
		Changed:      res.Changed,
		MatchDomains: rr.MatchDomains,
	})
}

func (e *coreEngine) resetUpstreamRules() string {
	e.mu.Lock()
	dataDir := e.resolvedDataDirLocked()
	e.mu.Unlock()

	cachePath := filepath.Join(dataDir, iosUpstreamCacheFile)
	if err := os.Remove(cachePath); err != nil && !os.IsNotExist(err) {
		return mustMarshalJSON(simpleResponse{OK: false, Error: fmt.Errorf("remove upstream cache: %w", err).Error()})
	}
	return e.reloadRules("")
}

func mustMarshalJSON(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		return `{"ok":false,"error":"json marshal failed"}`
	}
	return string(b)
}
