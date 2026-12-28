package sysproxy

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/xihale/snirect/internal/logger"
)

const defaultMacOSMaxConcurrency = 4

type macOSCommandRunner func(ctx context.Context, name string, args ...string) ([]byte, error)

func normalizeMacOSConcurrency(limit int) int {
	if limit <= 0 {
		return defaultMacOSMaxConcurrency
	}
	return limit
}

func wrapMacOSRunnerWithSem(sem chan struct{}, run macOSCommandRunner) macOSCommandRunner {
	return func(ctx context.Context, name string, args ...string) ([]byte, error) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		select {
		case sem <- struct{}{}:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		defer func() { <-sem }()
		return run(ctx, name, args...)
	}
}

type macOSProbeKind uint8

const (
	macOSProbeAuto macOSProbeKind = iota
	macOSProbeWeb
	macOSProbeSecureWeb
)

type macOSProbeJob struct {
	serviceIdx int
	service    string
	kind       macOSProbeKind
	flag       string
}

type macOSServiceProbeState struct {
	autoOut   string
	webOut    string
	secureOut string
	completed int
	done      bool
	mode      ProxyMode
}

// probeMacOSProxyStatus probes enabled macOS network services with bounded
// concurrency, running -getautoproxyurl, -getwebproxy, and -getsecurewebproxy
// concurrently per service and returning the first active ProxyMode in the
// original service order. Remaining probes are cancelled only after all earlier
// service indices are resolved and an active service is confirmed.
func probeMacOSProxyStatus(ctx context.Context, services []string, maxConcurrency int, run macOSCommandRunner) ProxyStatus {
	if len(services) == 0 {
		return ProxyStatus{Mode: ProxyModeNone}
	}
	if ctx == nil {
		ctx = context.Background()
	}

	probeCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	jobs := make([]macOSProbeJob, 0, len(services)*3)
	for i, svc := range services {
		jobs = append(jobs,
			macOSProbeJob{serviceIdx: i, service: svc, kind: macOSProbeAuto, flag: "-getautoproxyurl"},
			macOSProbeJob{serviceIdx: i, service: svc, kind: macOSProbeWeb, flag: "-getwebproxy"},
			macOSProbeJob{serviceIdx: i, service: svc, kind: macOSProbeSecureWeb, flag: "-getsecurewebproxy"},
		)
	}

	states := make([]macOSServiceProbeState, len(services))
	var (
		mu             sync.Mutex
		resolvedPrefix int
		nextJob        atomic.Int64
	)

	workers := min(normalizeMacOSConcurrency(maxConcurrency), len(jobs))
	var wg sync.WaitGroup
	wg.Add(workers)
	for range workers {
		go func() {
			defer wg.Done()
			for {
				if probeCtx.Err() != nil {
					return
				}
				idx := int(nextJob.Add(1) - 1)
				if idx >= len(jobs) {
					return
				}
				job := jobs[idx]

				mu.Lock()
				alreadyDone := states[job.serviceIdx].done
				mu.Unlock()
				if alreadyDone {
					continue
				}

				out, err := run(probeCtx, "networksetup", job.flag, job.service)
				outStr := ""
				if err == nil {
					outStr = string(out)
				}

				mu.Lock()
				st := &states[job.serviceIdx]
				if !st.done {
					switch job.kind {
					case macOSProbeAuto:
						st.autoOut = outStr
						if IsMacOSAutoProxyEnabled(st.autoOut) {
							st.done = true
							st.mode = ProxyModePAC
						}
					case macOSProbeWeb:
						st.webOut = outStr
					case macOSProbeSecureWeb:
						st.secureOut = outStr
					}
					st.completed++
					if !st.done && st.completed == 3 {
						st.done = true
						st.mode = ParseMacOSProxyMode(st.autoOut, st.webOut, st.secureOut)
					}
					if st.done {
						for resolvedPrefix < len(states) && states[resolvedPrefix].done {
							if states[resolvedPrefix].mode != ProxyModeNone {
								cancel()
								break
							}
							resolvedPrefix++
						}
					}
				}
				mu.Unlock()
			}
		}()
	}
	wg.Wait()

	for _, st := range states {
		if st.done && st.mode != ProxyModeNone {
			return ProxyStatus{Enabled: true, Mode: st.mode}
		}
	}
	return ProxyStatus{Mode: ProxyModeNone}
}

type macOSInterfaceOp struct {
	listErrMsg            string
	emptyErrMsg           string
	failOnEmpty           bool
	failErrPrefix         string
	failFastPerIface      bool
	commandsFor           func(iface string) [][]string
	commandsForWithRunner func(ctx context.Context, iface string, run macOSCommandRunner) [][]string
	onBeforeIface         func(iface string)
	onAfterIface          func(iface string)
	onCmdError            func(iface string, argv []string, err error, outStr string)
}

type macOSInterfaceOpResult struct {
	attempted bool
	succeeded bool
	errs      []error
}

// macOSGlobalClearCommandsForService queries HTTP and HTTPS global proxy state
// concurrently for iface before constructing the networksetup clear commands.
func macOSGlobalClearCommandsForService(ctx context.Context, iface string, run macOSCommandRunner) [][]string {
	var (
		wg         sync.WaitGroup
		clearHTTP  bool
		clearHTTPS bool
	)
	wg.Add(2)
	go func() {
		defer wg.Done()
		if out, err := run(ctx, "networksetup", "-getwebproxy", iface); err == nil {
			clearHTTP = IsMacOSGlobalProxyEnabled(string(out))
		}
	}()
	go func() {
		defer wg.Done()
		if out, err := run(ctx, "networksetup", "-getsecurewebproxy", iface); err == nil {
			clearHTTPS = IsMacOSGlobalProxyEnabled(string(out))
		}
	}()
	wg.Wait()
	return macOSGlobalClearCommands(iface, clearHTTP, clearHTTPS)
}

func runMacOSInterfaceOpWithRunner(
	ctx context.Context,
	op macOSInterfaceOp,
	maxConcurrency int,
	readRun macOSCommandRunner,
	writeRun macOSCommandRunner,
) error {
	if ctx == nil {
		ctx = context.Background()
	}

	output, err := readRun(ctx, "networksetup", "-listallnetworkservices")
	if err != nil {
		logger.System().Warn(op.listErrMsg, "error", err)
		return fmt.Errorf("failed to list network interfaces via networksetup: %w", err)
	}

	interfaces := parseMacOSNetworkServices(string(output))
	if len(interfaces) == 0 {
		if op.failOnEmpty {
			logger.System().Warn(op.emptyErrMsg)
			return errors.New("no active network interfaces found")
		}
		return nil
	}

	limit := normalizeMacOSConcurrency(maxConcurrency)
	sem := make(chan struct{}, limit)
	boundedRead := wrapMacOSRunnerWithSem(sem, readRun)
	boundedWrite := wrapMacOSRunnerWithSem(sem, writeRun)

	results := make([]macOSInterfaceOpResult, len(interfaces))
	workers := min(limit, len(interfaces))
	var (
		nextIdx atomic.Int64
		wg      sync.WaitGroup
	)
	wg.Add(workers)
	for range workers {
		go func() {
			defer wg.Done()
			for {
				i := int(nextIdx.Add(1) - 1)
				if i >= len(interfaces) {
					return
				}
				iface := interfaces[i]

				var cmds [][]string
				if op.commandsForWithRunner != nil {
					cmds = op.commandsForWithRunner(ctx, iface, boundedRead)
				} else if op.commandsFor != nil {
					cmds = op.commandsFor(iface)
				}
				if len(cmds) == 0 {
					continue
				}

				res := macOSInterfaceOpResult{attempted: true}
				if op.onBeforeIface != nil {
					op.onBeforeIface(iface)
				}

				ifaceErr := false
				for _, argv := range cmds {
					if len(argv) == 0 {
						continue
					}
					if output, err := boundedWrite(ctx, argv[0], argv[1:]...); err != nil {
						outStr := strings.TrimSpace(string(output))
						if op.onCmdError != nil {
							op.onCmdError(iface, argv, err, outStr)
						}
						res.errs = append(res.errs, formatMacOSInterfaceError(iface, err, outStr))
						ifaceErr = true
						if op.failFastPerIface {
							break
						}
					}
				}
				if !ifaceErr {
					if op.onAfterIface != nil {
						op.onAfterIface(iface)
					}
					res.succeeded = true
				}
				results[i] = res
			}
		}()
	}
	wg.Wait()

	var (
		errs      []error
		attempted int
		succeeded int
	)
	for _, r := range results {
		if r.attempted {
			attempted++
		}
		if r.succeeded {
			succeeded++
		}
		errs = append(errs, r.errs...)
	}

	return aggregateMacOSInterfaceErrors(op.failErrPrefix, attempted, succeeded, errs)
}
