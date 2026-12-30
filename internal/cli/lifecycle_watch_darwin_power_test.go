package cli

import (
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestHandleDarwinPowerMessage(t *testing.T) {
	t.Run("kIOMessageCanSystemSleep acknowledges without emitting event", func(t *testing.T) {
		ch := make(chan LifecycleEvent, 4)
		var acked []uintptr

		handleDarwinPowerMessage(ioMessageCanSystemSleep, 0x1234, ch, func(arg uintptr) {
			acked = append(acked, arg)
		})

		if !slices.Equal(acked, []uintptr{0x1234}) {
			t.Fatalf("acked = %v, want [0x1234]", acked)
		}
		select {
		case ev := <-ch:
			t.Fatalf("unexpected lifecycle event %s", ev)
		default:
		}
	})

	t.Run("kIOMessageSystemWillSleep emits EventSleep and acknowledges", func(t *testing.T) {
		ch := make(chan LifecycleEvent, 4)
		var acked []uintptr

		handleDarwinPowerMessage(ioMessageSystemWillSleep, 0x5678, ch, func(arg uintptr) {
			acked = append(acked, arg)
		})

		if !slices.Equal(acked, []uintptr{0x5678}) {
			t.Fatalf("acked = %v, want [0x5678]", acked)
		}
		select {
		case ev := <-ch:
			if ev != EventSleep {
				t.Fatalf("event = %s, want %s", ev, EventSleep)
			}
		default:
			t.Fatal("expected EventSleep, got none")
		}
	})

	t.Run("kIOMessageSystemHasPoweredOn emits EventWake without acknowledging", func(t *testing.T) {
		ch := make(chan LifecycleEvent, 4)
		var acked []uintptr

		handleDarwinPowerMessage(ioMessageSystemHasPoweredOn, 0x9abc, ch, func(arg uintptr) {
			acked = append(acked, arg)
		})

		if len(acked) != 0 {
			t.Fatalf("expected no power change ack, got %v", acked)
		}
		select {
		case ev := <-ch:
			if ev != EventWake {
				t.Fatalf("event = %s, want %s", ev, EventWake)
			}
		default:
			t.Fatal("expected EventWake, got none")
		}
	})

	t.Run("unknown message is ignored", func(t *testing.T) {
		ch := make(chan LifecycleEvent, 4)
		var acked []uintptr

		handleDarwinPowerMessage(0xe0000290, 0x1111, ch, func(arg uintptr) {
			acked = append(acked, arg)
		})

		if len(acked) != 0 {
			t.Fatalf("expected no ack, got %v", acked)
		}
		select {
		case ev := <-ch:
			t.Fatalf("unexpected event %s", ev)
		default:
		}
	})

	t.Run("full channel never blocks IOAllowPowerChange", func(t *testing.T) {
		// Unbuffered channel with no reader simulates a blocked/busy consumer.
		ch := make(chan LifecycleEvent)
		var acked atomic.Uintptr

		done := make(chan struct{})
		go func() {
			handleDarwinPowerMessage(ioMessageSystemWillSleep, 0xbeef, ch, func(arg uintptr) {
				acked.Store(arg)
			})
			close(done)
		}()

		select {
		case <-done:
		case <-time.After(time.Second):
			t.Fatal("handleDarwinPowerMessage blocked on full channel")
		}
		if got := acked.Load(); got != 0xbeef {
			t.Fatalf("acked = %#x, want 0xbeef", got)
		}
	})
}

type fakeDarwinPowerEnv struct {
	mu               sync.Mutex
	calls            []string
	addedMode        uintptr
	addedSource      uintptr
	addedRL          uintptr
	ackedPort        []uint32
	ackedArg         []uintptr
	registeredCB     func(uint32, uintptr)
	unregisterCalled atomic.Bool
	libsClosed       atomic.Bool

	runLoopEntered chan struct{}
	runLoopStopCh  chan struct{}
	stopOnce       sync.Once
}

func newFakeDarwinPowerEnv() *fakeDarwinPowerEnv {
	return &fakeDarwinPowerEnv{
		runLoopEntered: make(chan struct{}),
		runLoopStopCh:  make(chan struct{}),
	}
}

func (f *fakeDarwinPowerEnv) record(name string) {
	f.mu.Lock()
	f.calls = append(f.calls, name)
	f.mu.Unlock()
}

func (f *fakeDarwinPowerEnv) bindings() darwinPowerBindings {
	const (
		fakeRootPort   uint32  = 42
		fakeNotifier   uint32  = 77
		fakeNotifyPort uintptr = 0x1001
		fakeSource     uintptr = 0x2002
		fakeRunLoop    uintptr = 0x3003
		fakeMode       uintptr = 0x4004
	)

	return darwinPowerBindings{
		registerForSystemPower: func(refcon uintptr, notifyPort *uintptr, callback uintptr, notifier *uint32) uint32 {
			f.record("IORegisterForSystemPower")
			*notifyPort = fakeNotifyPort
			*notifier = fakeNotifier
			return fakeRootPort
		},
		deregisterForSystemPower: func(notifier *uint32) int32 {
			f.record("IODeregisterForSystemPower")
			if notifier != nil {
				*notifier = 0
			}
			return 0
		},
		allowPowerChange: func(kernelPort uint32, notificationID uintptr) int32 {
			f.mu.Lock()
			f.ackedPort = append(f.ackedPort, kernelPort)
			f.ackedArg = append(f.ackedArg, notificationID)
			f.mu.Unlock()
			return 0
		},
		serviceClose: func(connect uint32) int32 {
			f.record("IOServiceClose")
			return 0
		},
		notificationPortGetRunLoopSource: func(notifyPort uintptr) uintptr {
			f.record("IONotificationPortGetRunLoopSource")
			return fakeSource
		},
		notificationPortDestroy: func(notifyPort uintptr) {
			f.record("IONotificationPortDestroy")
		},
		runLoopGetCurrent: func() uintptr {
			f.record("CFRunLoopGetCurrent")
			return fakeRunLoop
		},
		runLoopAddSource: func(rl, source, mode uintptr) {
			f.mu.Lock()
			f.addedRL = rl
			f.addedSource = source
			f.addedMode = mode
			f.calls = append(f.calls, "CFRunLoopAddSource")
			f.mu.Unlock()
		},
		runLoopRemoveSource: func(rl, source, mode uintptr) {
			f.record("CFRunLoopRemoveSource")
		},
		runLoopRun: func() {
			f.record("CFRunLoopRun")
			close(f.runLoopEntered)
			<-f.runLoopStopCh
		},
		runLoopStop: func(rl uintptr) {
			f.record("CFRunLoopStop")
			f.stopOnce.Do(func() {
				close(f.runLoopStopCh)
			})
		},
		defaultRunLoopMode: fakeMode,
		closeLibs: func() {
			f.libsClosed.Store(true)
		},
	}
}

func (f *fakeDarwinPowerEnv) makeCallback(handler func(uint32, uintptr)) (uintptr, uintptr, func()) {
	f.mu.Lock()
	f.registeredCB = handler
	f.mu.Unlock()
	return 1, 0xdeadbeef, func() {
		f.unregisterCalled.Store(true)
	}
}

func TestStartDarwinPowerLoop_EventsAndCleanShutdown(t *testing.T) {
	env := newFakeDarwinPowerEnv()
	events := make(chan LifecycleEvent, 8)
	var closed atomic.Bool
	var wg sync.WaitGroup

	stopFn, cleanupFn, err := startDarwinPowerLoop(events, &closed, &wg, env.bindings(), env.makeCallback)
	if err != nil {
		t.Fatalf("startDarwinPowerLoop: %v", err)
	}

	select {
	case <-env.runLoopEntered:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for CFRunLoopRun")
	}

	env.mu.Lock()
	cb := env.registeredCB
	rl := env.addedRL
	source := env.addedSource
	mode := env.addedMode
	env.mu.Unlock()

	if rl != 0x3003 {
		t.Fatalf("CFRunLoopAddSource runLoop = %#x, want 0x3003", rl)
	}
	if source != 0x2002 {
		t.Fatalf("CFRunLoopAddSource source = %#x, want 0x2002", source)
	}
	if mode != 0x4004 {
		t.Fatalf("CFRunLoopAddSource mode = %#x, want 0x4004", mode)
	}

	// Simulate macOS sleep/wake notification sequence.
	cb(ioMessageCanSystemSleep, 0xaa)
	cb(ioMessageSystemWillSleep, 0xbb)
	cb(ioMessageSystemHasPoweredOn, 0xcc)

	expectEvent := func(want LifecycleEvent) {
		t.Helper()
		select {
		case got := <-events:
			if got != want {
				t.Fatalf("got %s, want %s", got, want)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("timed out waiting for %s", want)
		}
	}

	expectEvent(EventSleep)
	expectEvent(EventWake)

	env.mu.Lock()
	ackedPorts := slices.Clone(env.ackedPort)
	ackedArgs := slices.Clone(env.ackedArg)
	env.mu.Unlock()

	if !slices.Equal(ackedPorts, []uint32{42, 42}) {
		t.Fatalf("IOAllowPowerChange ports = %v, want [42 42]", ackedPorts)
	}
	if !slices.Equal(ackedArgs, []uintptr{0xaa, 0xbb}) {
		t.Fatalf("IOAllowPowerChange args = %v, want [0xaa 0xbb]", ackedArgs)
	}

	// Clean shutdown: stop CFRunLoop -> wg.Wait -> cleanup handles.
	closed.Store(true)
	if err := stopFn(); err != nil {
		t.Fatalf("stopFn: %v", err)
	}
	wg.Wait()
	if err := cleanupFn(); err != nil {
		t.Fatalf("cleanupFn: %v", err)
	}

	// Repeated stop/cleanup calls must be safe no-ops.
	if err := stopFn(); err != nil {
		t.Fatalf("second stopFn: %v", err)
	}
	if err := cleanupFn(); err != nil {
		t.Fatalf("second cleanupFn: %v", err)
	}

	if !env.unregisterCalled.Load() {
		t.Fatal("expected callback unregister to be called")
	}
	if !env.libsClosed.Load() {
		t.Fatal("expected framework handles to be closed")
	}

	env.mu.Lock()
	calls := slices.Clone(env.calls)
	env.mu.Unlock()

	wantOrder := []string{
		"CFRunLoopStop",
		"CFRunLoopRemoveSource",
		"IODeregisterForSystemPower",
		"IOServiceClose",
		"IONotificationPortDestroy",
	}
	lastIdx := -1
	for _, want := range wantOrder {
		idx := slices.Index(calls, want)
		if idx == -1 {
			t.Fatalf("expected %s in call sequence %v", want, calls)
		}
		if idx <= lastIdx {
			t.Fatalf("expected %s after previous step in %v", want, calls)
		}
		lastIdx = idx
	}
}

func TestStartDarwinPowerLoop_ImmediateCloseNoDeadlock(t *testing.T) {
	// Simulate the race where CFRunLoopStop is called once before CFRunLoopRun
	// enters its wait state (first stop is ignored), verifying stopFn re-signals
	// and returns cleanly without deadlocking.
	var (
		inRunLoop atomic.Bool
		stopCh    = make(chan struct{})
		stopOnce  sync.Once
	)

	env := newFakeDarwinPowerEnv()
	b := env.bindings()
	b.runLoopRun = func() {
		time.Sleep(15 * time.Millisecond)
		inRunLoop.Store(true)
		<-stopCh
	}
	b.runLoopStop = func(rl uintptr) {
		if inRunLoop.Load() {
			stopOnce.Do(func() { close(stopCh) })
		}
	}

	events := make(chan LifecycleEvent, 4)
	var closed atomic.Bool
	var wg sync.WaitGroup

	stopFn, cleanupFn, err := startDarwinPowerLoop(events, &closed, &wg, b, env.makeCallback)
	if err != nil {
		t.Fatalf("startDarwinPowerLoop: %v", err)
	}

	done := make(chan struct{})
	go func() {
		closed.Store(true)
		_ = stopFn()
		wg.Wait()
		_ = cleanupFn()
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("immediate Close deadlocked")
	}
}

func TestStartDarwinPowerLoop_RegisterFailureCleansUp(t *testing.T) {
	env := newFakeDarwinPowerEnv()
	b := env.bindings()
	b.registerForSystemPower = func(uintptr, *uintptr, uintptr, *uint32) uint32 {
		return 0
	}

	events := make(chan LifecycleEvent, 4)
	var closed atomic.Bool
	var wg sync.WaitGroup

	_, _, err := startDarwinPowerLoop(events, &closed, &wg, b, env.makeCallback)
	if err == nil {
		t.Fatal("expected error when IORegisterForSystemPower returns 0")
	}
	wg.Wait()
	if !env.unregisterCalled.Load() {
		t.Fatal("expected callback unregister on registration failure")
	}
	if !env.libsClosed.Load() {
		t.Fatal("expected framework handles closed on registration failure")
	}
}
