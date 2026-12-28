package sysproxy

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const (
	testMacOSPACOn      = "URL: http://127.0.0.1:7654/pac/?t=1\nEnabled: Yes\n"
	testMacOSPACOff     = "URL: http://127.0.0.1:7654/pac/?t=1\nEnabled: No\n"
	testMacOSGlobalOn   = "Enabled: Yes\nServer: 127.0.0.1\nPort: 7654\n"
	testMacOSGlobalOff  = "Enabled: No\nServer: 127.0.0.1\nPort: 7654\n"
	testMacOSListHeader = "An asterisk (*) denotes that a network service is disabled.\n"
)

func recordMaxInFlight(inFlight, maxObserved *atomic.Int64) func() {
	cur := inFlight.Add(1)
	for {
		prev := maxObserved.Load()
		if cur <= prev || maxObserved.CompareAndSwap(prev, cur) {
			break
		}
	}
	return func() {
		inFlight.Add(-1)
	}
}

func TestProbeMacOSProxyStatus_ServiceOrderPrecedence(t *testing.T) {
	t.Run("earlier service wins even when later service finishes active first", func(t *testing.T) {
		services := []string{"Wi-Fi", "Ethernet", "Thunderbolt"}
		ethDone := make(chan struct{})
		var ethDoneOnce sync.Once
		var wifiAutoCanceled atomic.Bool

		runner := func(ctx context.Context, _ string, args ...string) ([]byte, error) {
			flag, svc := args[0], args[1]
			switch svc {
			case "Ethernet":
				if flag == "-getwebproxy" {
					defer ethDoneOnce.Do(func() { close(ethDone) })
					return []byte(testMacOSGlobalOn), nil
				}
				return []byte(testMacOSPACOff), nil
			case "Wi-Fi":
				select {
				case <-ethDone:
				case <-ctx.Done():
					if flag == "-getautoproxyurl" {
						wifiAutoCanceled.Store(true)
					}
					return nil, ctx.Err()
				case <-time.After(2 * time.Second):
					return nil, errors.New("timed out waiting for Ethernet")
				}
				if flag == "-getautoproxyurl" {
					return []byte(testMacOSPACOn), nil
				}
				return []byte(testMacOSGlobalOff), nil
			default:
				return []byte(testMacOSGlobalOff), nil
			}
		}

		got := probeMacOSProxyStatus(context.Background(), services, 4, runner)
		if wifiAutoCanceled.Load() {
			t.Fatal("earlier service Wi-Fi must not be cancelled when a later service finishes active")
		}
		want := ProxyStatus{Enabled: true, Mode: ProxyModePAC}
		if got != want {
			t.Fatalf("probeMacOSProxyStatus = %+v, want %+v", got, want)
		}
	})

	t.Run("later active service returned once earlier service finishes inactive", func(t *testing.T) {
		services := []string{"Wi-Fi", "Ethernet"}
		ethDone := make(chan struct{})
		var ethDoneOnce sync.Once

		runner := func(ctx context.Context, _ string, args ...string) ([]byte, error) {
			flag, svc := args[0], args[1]
			if svc == "Ethernet" {
				if flag == "-getsecurewebproxy" {
					defer ethDoneOnce.Do(func() { close(ethDone) })
					return []byte(testMacOSGlobalOn), nil
				}
				return []byte(testMacOSPACOff), nil
			}
			select {
			case <-ethDone:
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(2 * time.Second):
				return nil, errors.New("timed out waiting for Ethernet")
			}
			return []byte(testMacOSGlobalOff), nil
		}

		got := probeMacOSProxyStatus(context.Background(), services, 4, runner)
		want := ProxyStatus{Enabled: true, Mode: ProxyModeGlobal}
		if got != want {
			t.Fatalf("probeMacOSProxyStatus = %+v, want %+v", got, want)
		}
	})
}

func TestProbeMacOSProxyStatus_CancelsRemainingAfterEarlierActive(t *testing.T) {
	services := []string{"Wi-Fi", "Ethernet", "USB LAN", "VPN"}
	var canceledCount atomic.Int64
	var startedCount atomic.Int64

	runner := func(ctx context.Context, _ string, args ...string) ([]byte, error) {
		startedCount.Add(1)
		flag, svc := args[0], args[1]
		if svc == "Wi-Fi" && flag == "-getautoproxyurl" {
			return []byte(testMacOSPACOn), nil
		}
		select {
		case <-ctx.Done():
			canceledCount.Add(1)
			return nil, ctx.Err()
		case <-time.After(2 * time.Second):
			return []byte(testMacOSGlobalOff), nil
		}
	}

	start := time.Now()
	got := probeMacOSProxyStatus(context.Background(), services, 4, runner)
	elapsed := time.Since(start)

	want := ProxyStatus{Enabled: true, Mode: ProxyModePAC}
	if got != want {
		t.Fatalf("probeMacOSProxyStatus = %+v, want %+v", got, want)
	}
	if elapsed > time.Second {
		t.Fatalf("expected early cancellation after Wi-Fi active, took %v", elapsed)
	}
	if startedCount.Load() >= int64(len(services)*3) && canceledCount.Load() == 0 {
		t.Fatalf("expected remaining probes to be cancelled or skipped, started=%d canceled=%d", startedCount.Load(), canceledCount.Load())
	}
}

func TestProbeMacOSProxyStatus_PerServiceConcurrentProbes(t *testing.T) {
	var arrived atomic.Int64
	allArrived := make(chan struct{})

	runner := func(ctx context.Context, _ string, args ...string) ([]byte, error) {
		if arrived.Add(1) == 3 {
			close(allArrived)
		}
		select {
		case <-allArrived:
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(2 * time.Second):
			return nil, errors.New("probes for a single service did not run concurrently")
		}
		if args[0] == "-getsecurewebproxy" {
			return []byte(testMacOSGlobalOn), nil
		}
		return []byte(testMacOSGlobalOff), nil
	}

	got := probeMacOSProxyStatus(context.Background(), []string{"Wi-Fi"}, 4, runner)
	want := ProxyStatus{Enabled: true, Mode: ProxyModeGlobal}
	if got != want {
		t.Fatalf("probeMacOSProxyStatus = %+v, want %+v", got, want)
	}
}

func TestProbeMacOSProxyStatus_WorkerCap(t *testing.T) {
	services := make([]string, 8)
	for i := range services {
		services[i] = fmt.Sprintf("svc-%d", i)
	}

	const capLimit = 3
	var inFlight, maxObserved atomic.Int64

	runner := func(_ context.Context, _ string, _ ...string) ([]byte, error) {
		defer recordMaxInFlight(&inFlight, &maxObserved)()
		time.Sleep(2 * time.Millisecond)
		return []byte(testMacOSGlobalOff), nil
	}

	got := probeMacOSProxyStatus(context.Background(), services, capLimit, runner)
	if got != (ProxyStatus{Mode: ProxyModeNone}) {
		t.Fatalf("probeMacOSProxyStatus = %+v, want none", got)
	}
	if maxObserved.Load() > capLimit {
		t.Fatalf("max concurrent probes = %d, exceeded cap %d", maxObserved.Load(), capLimit)
	}
	if maxObserved.Load() < 2 {
		t.Fatalf("expected concurrent execution (>=2), observed max %d", maxObserved.Load())
	}
}

func TestRunMacOSInterfaceOp_BoundedConcurrencyAndErrorOrder(t *testing.T) {
	services := []string{"svc-0", "svc-1", "svc-2", "svc-3", "svc-4", "svc-5", "svc-6", "svc-7"}
	listOut := testMacOSListHeader + strings.Join(services, "\n") + "\n"

	const capLimit = 3
	var inFlight, maxObserved atomic.Int64

	readRun := func(_ context.Context, _ string, args ...string) ([]byte, error) {
		if len(args) == 1 && args[0] == "-listallnetworkservices" {
			return []byte(listOut), nil
		}
		return nil, errors.New("unexpected read command")
	}

	writeRun := func(_ context.Context, _ string, args ...string) ([]byte, error) {
		defer recordMaxInFlight(&inFlight, &maxObserved)()
		// Delay earlier services slightly longer so later services finish first,
		// proving error aggregation preserves original service order.
		svc := args[1]
		if strings.HasPrefix(svc, "svc-0") || strings.HasPrefix(svc, "svc-1") {
			time.Sleep(8 * time.Millisecond)
		} else {
			time.Sleep(2 * time.Millisecond)
		}
		return []byte("denied-" + svc), fmt.Errorf("err-%s", svc)
	}

	err := runMacOSInterfaceOpWithRunner(
		context.Background(),
		macOSInterfaceOp{
			listErrMsg:    "list failed",
			emptyErrMsg:   "empty",
			failOnEmpty:   true,
			failErrPrefix: "failed to set PAC proxy on network interfaces",
			commandsFor: func(iface string) [][]string {
				return [][]string{{"networksetup", "-setautoproxyurl", iface, "http://127.0.0.1:7654/pac/"}}
			},
		},
		capLimit,
		readRun,
		writeRun,
	)
	if err == nil {
		t.Fatal("expected aggregated error when all services fail")
	}
	if maxObserved.Load() > capLimit {
		t.Fatalf("max concurrent mutations = %d, exceeded cap %d", maxObserved.Load(), capLimit)
	}
	if maxObserved.Load() < 2 {
		t.Fatalf("expected concurrent mutations (>=2), observed max %d", maxObserved.Load())
	}

	errMsg := err.Error()
	prevIdx := -1
	for _, svc := range services {
		want := fmt.Sprintf("%s: err-%s (denied-%s)", svc, svc, svc)
		idx := strings.Index(errMsg, want)
		if idx < 0 {
			t.Fatalf("aggregated error missing %q:\n%s", want, errMsg)
		}
		if idx <= prevIdx {
			t.Fatalf("error for %s appeared out of service order in:\n%s", svc, errMsg)
		}
		prevIdx = idx
	}
}

func TestRunMacOSInterfaceOp_FailOnEmptyAndPartialSuccess(t *testing.T) {
	t.Run("failOnEmpty true returns error when no active services", func(t *testing.T) {
		readRun := func(_ context.Context, _ string, _ ...string) ([]byte, error) {
			return []byte(testMacOSListHeader + "*Wi-Fi\n"), nil
		}
		err := runMacOSInterfaceOpWithRunner(context.Background(), macOSInterfaceOp{
			failOnEmpty: true,
			emptyErrMsg: "no active interfaces",
		}, 4, readRun, readRun)
		if err == nil || !strings.Contains(err.Error(), "no active network interfaces found") {
			t.Fatalf("got err = %v, want no active network interfaces found", err)
		}
	})

	t.Run("failOnEmpty false returns nil when no active services", func(t *testing.T) {
		readRun := func(_ context.Context, _ string, _ ...string) ([]byte, error) {
			return []byte(testMacOSListHeader + "*Wi-Fi\n"), nil
		}
		err := runMacOSInterfaceOpWithRunner(context.Background(), macOSInterfaceOp{
			failOnEmpty: false,
		}, 4, readRun, readRun)
		if err != nil {
			t.Fatalf("got err = %v, want nil", err)
		}
	})

	t.Run("partial success returns nil via aggregateMacOSInterfaceErrors", func(t *testing.T) {
		readRun := func(_ context.Context, _ string, _ ...string) ([]byte, error) {
			return []byte(testMacOSListHeader + "Wi-Fi\nEthernet\n"), nil
		}
		writeRun := func(_ context.Context, _ string, args ...string) ([]byte, error) {
			if args[1] == "Wi-Fi" {
				return []byte("failed"), errors.New("exit status 1")
			}
			return nil, nil
		}
		err := runMacOSInterfaceOpWithRunner(context.Background(), macOSInterfaceOp{
			failErrPrefix: "failed op",
			commandsFor: func(iface string) [][]string {
				return [][]string{{"networksetup", "-setautoproxystate", iface, "off"}}
			},
		}, 4, readRun, writeRun)
		if err != nil {
			t.Fatalf("expected nil on partial success, got %v", err)
		}
	})
}

func TestRunMacOSInterfaceOp_FailFastPerIface(t *testing.T) {
	readRun := func(_ context.Context, _ string, _ ...string) ([]byte, error) {
		return []byte(testMacOSListHeader + "Wi-Fi\nEthernet\n"), nil
	}

	var (
		mu       sync.Mutex
		recorded = map[string][]string{}
	)
	writeRun := func(_ context.Context, _ string, args ...string) ([]byte, error) {
		flag, svc := args[0], args[1]
		mu.Lock()
		recorded[svc] = append(recorded[svc], flag)
		mu.Unlock()
		if svc == "Wi-Fi" && flag == "-setsecurewebproxy" {
			return []byte("boom"), errors.New("exit status 1")
		}
		return nil, nil
	}

	err := runMacOSInterfaceOpWithRunner(context.Background(), macOSInterfaceOp{
		failOnEmpty:      true,
		failErrPrefix:    "failed to set global proxy on network interfaces",
		failFastPerIface: true,
		commandsFor: func(iface string) [][]string {
			return macOSGlobalSetCommands(iface, "127.0.0.1", 7654)
		},
	}, 4, readRun, writeRun)
	if err != nil {
		t.Fatalf("expected nil because Ethernet succeeded, got %v", err)
	}

	wantWiFi := []string{"-setwebproxy", "-setsecurewebproxy"}
	if !reflect.DeepEqual(recorded["Wi-Fi"], wantWiFi) {
		t.Fatalf("Wi-Fi commands = %v, want %v (failFastPerIface should stop after second command)", recorded["Wi-Fi"], wantWiFi)
	}
	wantEth := []string{"-setwebproxy", "-setsecurewebproxy", "-setwebproxystate", "-setsecurewebproxystate"}
	if !reflect.DeepEqual(recorded["Ethernet"], wantEth) {
		t.Fatalf("Ethernet commands = %v, want %v", recorded["Ethernet"], wantEth)
	}
}

func TestMacOSGlobalClearCommandsForService_ConcurrentReadsAndCap(t *testing.T) {
	t.Run("reads webproxy and securewebproxy concurrently per service", func(t *testing.T) {
		var arrived atomic.Int64
		bothArrived := make(chan struct{})

		runner := func(ctx context.Context, _ string, args ...string) ([]byte, error) {
			if arrived.Add(1) == 2 {
				close(bothArrived)
			}
			select {
			case <-bothArrived:
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(2 * time.Second):
				return nil, errors.New("webproxy and securewebproxy reads did not overlap")
			}
			if args[0] == "-getwebproxy" {
				return []byte(testMacOSGlobalOn), nil
			}
			return []byte(testMacOSGlobalOff), nil
		}

		got := macOSGlobalClearCommandsForService(context.Background(), "Wi-Fi", runner)
		want := [][]string{{"networksetup", "-setwebproxystate", "Wi-Fi", "off"}}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("macOSGlobalClearCommandsForService = %#v, want %#v", got, want)
		}
	})

	t.Run("shared concurrency cap bounds combined reads and writes", func(t *testing.T) {
		services := []string{"svc-0", "svc-1", "svc-2", "svc-3", "svc-4", "svc-5"}
		listOut := testMacOSListHeader + strings.Join(services, "\n") + "\n"

		const capLimit = 3
		var inFlight, maxObserved atomic.Int64
		var cleared atomic.Int64

		readRun := func(_ context.Context, _ string, args ...string) ([]byte, error) {
			if args[0] == "-listallnetworkservices" {
				return []byte(listOut), nil
			}
			defer recordMaxInFlight(&inFlight, &maxObserved)()
			time.Sleep(2 * time.Millisecond)
			return []byte(testMacOSGlobalOn), nil
		}
		writeRun := func(_ context.Context, _ string, _ ...string) ([]byte, error) {
			defer recordMaxInFlight(&inFlight, &maxObserved)()
			time.Sleep(2 * time.Millisecond)
			cleared.Add(1)
			return nil, nil
		}

		err := runMacOSInterfaceOpWithRunner(context.Background(), macOSInterfaceOp{
			failErrPrefix:         "failed to clear global proxy on network interfaces",
			commandsForWithRunner: macOSGlobalClearCommandsForService,
		}, capLimit, readRun, writeRun)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if maxObserved.Load() > capLimit {
			t.Fatalf("combined read+write concurrency = %d, exceeded cap %d", maxObserved.Load(), capLimit)
		}
		if wantCleared := int64(len(services) * 2); cleared.Load() != wantCleared {
			t.Fatalf("cleared commands = %d, want %d", cleared.Load(), wantCleared)
		}
	})
}

func BenchmarkMacOSProxyStatus_SerialVsConcurrent(b *testing.B) {
	services := []string{"Wi-Fi", "Ethernet", "Thunderbolt Bridge", "USB LAN", "VPN 1", "VPN 2"}
	fakeRunner := func(_ context.Context, _ string, _ ...string) ([]byte, error) {
		time.Sleep(time.Millisecond)
		return []byte(testMacOSGlobalOff), nil
	}

	for _, tc := range []struct {
		name  string
		limit int
	}{
		{name: "serial_cap1", limit: 1},
		{name: "concurrent_cap4", limit: defaultMacOSMaxConcurrency},
	} {
		b.Run(tc.name, func(b *testing.B) {
			for b.Loop() {
				_ = probeMacOSProxyStatus(context.Background(), services, tc.limit, fakeRunner)
			}
		})
	}
}

func BenchmarkMacOSInterfaceOp_SerialVsConcurrent(b *testing.B) {
	services := []string{"Wi-Fi", "Ethernet", "Thunderbolt Bridge", "USB LAN", "VPN 1", "VPN 2"}
	listOut := []byte(testMacOSListHeader + strings.Join(services, "\n") + "\n")

	readRun := func(_ context.Context, _ string, args ...string) ([]byte, error) {
		if args[0] == "-listallnetworkservices" {
			return listOut, nil
		}
		time.Sleep(time.Millisecond)
		return []byte(testMacOSGlobalOn), nil
	}
	writeRun := func(_ context.Context, _ string, _ ...string) ([]byte, error) {
		time.Sleep(time.Millisecond)
		return nil, nil
	}
	op := macOSInterfaceOp{
		failErrPrefix:         "failed to clear global proxy on network interfaces",
		commandsForWithRunner: macOSGlobalClearCommandsForService,
	}

	for _, tc := range []struct {
		name  string
		limit int
	}{
		{name: "serial_cap1", limit: 1},
		{name: "concurrent_cap4", limit: defaultMacOSMaxConcurrency},
	} {
		b.Run(tc.name, func(b *testing.B) {
			for b.Loop() {
				if err := runMacOSInterfaceOpWithRunner(context.Background(), op, tc.limit, readRun, writeRun); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
