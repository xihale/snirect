package cli

import (
	"errors"
	"fmt"
	"runtime"
	"sync"
	"sync/atomic"
	"time"
)

// IOKit power management message constants from <IOKit/IOMessage.h>:
//
//	iokit_common_msg(msg) = (0x38 << 26) | msg = 0xe0000000 | msg
const (
	ioMessageCanSystemSleep     uint32 = 0xe0000270 // kIOMessageCanSystemSleep
	ioMessageSystemWillSleep    uint32 = 0xe0000280 // kIOMessageSystemWillSleep
	ioMessageSystemHasPoweredOn uint32 = 0xe0000300 // kIOMessageSystemHasPoweredOn
)

// darwinPowerBindings holds the dynamically loaded IOKit and CoreFoundation
// function pointers needed to observe macOS system sleep/wake transitions.
type darwinPowerBindings struct {
	registerForSystemPower           func(refcon uintptr, notifyPort *uintptr, callback uintptr, notifier *uint32) uint32
	deregisterForSystemPower         func(notifier *uint32) int32
	allowPowerChange                 func(kernelPort uint32, notificationID uintptr) int32
	serviceClose                     func(connect uint32) int32
	notificationPortGetRunLoopSource func(notifyPort uintptr) uintptr
	notificationPortDestroy          func(notifyPort uintptr)

	runLoopGetCurrent   func() uintptr
	runLoopAddSource    func(rl, source, mode uintptr)
	runLoopRemoveSource func(rl, source, mode uintptr)
	runLoopRun          func()
	runLoopStop         func(rl uintptr)
	defaultRunLoopMode  uintptr

	closeLibs func()
}

// handleDarwinPowerMessage translates IOKit system power notifications into
// LifecycleEvents and acknowledges power transitions via allowPowerChange.
//
// For kIOMessageCanSystemSleep and kIOMessageSystemWillSleep, allowPowerChange
// is invoked immediately without blocking so macOS never stalls system sleep
// waiting for the 30-second client acknowledgment timeout.
func handleDarwinPowerMessage(
	messageType uint32,
	messageArgument uintptr,
	events chan<- LifecycleEvent,
	allowPowerChange func(uintptr),
) {
	switch messageType {
	case ioMessageCanSystemSleep:
		if allowPowerChange != nil {
			allowPowerChange(messageArgument)
		}
	case ioMessageSystemWillSleep:
		if events != nil {
			sendLifecycleEvent(events, EventSleep)
		}
		if allowPowerChange != nil {
			allowPowerChange(messageArgument)
		}
	case ioMessageSystemHasPoweredOn:
		if events != nil {
			sendLifecycleEvent(events, EventWake)
		}
	}
}

type darwinPowerCallbackFactory func(handler func(messageType uint32, messageArgument uintptr)) (refcon uintptr, cbAddr uintptr, unregister func())

// startDarwinPowerLoop registers for macOS system power notifications on a
// dedicated OS-locked goroutine running a CoreFoundation run loop.
//
// It returns:
//   - stopFn: stops the CFRunLoop and waits until the run loop exits (safe to call before wg.Wait).
//   - cleanupFn: releases IOKit handles and callback registrations (must be called after wg.Wait).
func startDarwinPowerLoop(
	events chan<- LifecycleEvent,
	closed *atomic.Bool,
	wg *sync.WaitGroup,
	bindings darwinPowerBindings,
	makeCallback darwinPowerCallbackFactory,
) (stopFn func() error, cleanupFn func() error, err error) {
	if bindings.registerForSystemPower == nil ||
		bindings.deregisterForSystemPower == nil ||
		bindings.allowPowerChange == nil ||
		bindings.serviceClose == nil ||
		bindings.notificationPortGetRunLoopSource == nil ||
		bindings.notificationPortDestroy == nil ||
		bindings.runLoopGetCurrent == nil ||
		bindings.runLoopAddSource == nil ||
		bindings.runLoopRun == nil ||
		bindings.runLoopStop == nil ||
		bindings.defaultRunLoopMode == 0 {
		if bindings.closeLibs != nil {
			bindings.closeLibs()
		}
		return nil, nil, errors.New("incomplete IOKit/CoreFoundation bindings")
	}

	var rootPort atomic.Uint32
	allowFn := func(notificationID uintptr) {
		if port := rootPort.Load(); port != 0 {
			_ = bindings.allowPowerChange(port, notificationID)
		}
	}

	refcon, cbAddr, unregisterCB := makeCallback(func(messageType uint32, messageArgument uintptr) {
		var dst chan<- LifecycleEvent
		if closed == nil || !closed.Load() {
			dst = events
		}
		handleDarwinPowerMessage(messageType, messageArgument, dst, allowFn)
	})

	type initResult struct {
		rootPort   uint32
		notifyPort uintptr
		notifier   *uint32
		err        error
	}
	initCh := make(chan initResult, 1)
	loopDone := make(chan struct{})

	var (
		stopped  atomic.Bool
		rlMu     sync.Mutex
		rl       uintptr
		rlActive bool
	)

	wg.Go(func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		defer close(loopDone)

		var notifyPort uintptr
		notifier := new(uint32)
		port := bindings.registerForSystemPower(refcon, &notifyPort, cbAddr, notifier)
		if port == 0 {
			initCh <- initResult{err: errors.New("IORegisterForSystemPower returned 0")}
			return
		}
		rootPort.Store(port)

		source := bindings.notificationPortGetRunLoopSource(notifyPort)
		if source == 0 {
			_ = bindings.deregisterForSystemPower(notifier)
			_ = bindings.serviceClose(port)
			bindings.notificationPortDestroy(notifyPort)
			rootPort.Store(0)
			initCh <- initResult{err: errors.New("IONotificationPortGetRunLoopSource returned 0")}
			return
		}

		currentRL := bindings.runLoopGetCurrent()
		if currentRL == 0 {
			_ = bindings.deregisterForSystemPower(notifier)
			_ = bindings.serviceClose(port)
			bindings.notificationPortDestroy(notifyPort)
			rootPort.Store(0)
			initCh <- initResult{err: errors.New("CFRunLoopGetCurrent returned 0")}
			return
		}

		bindings.runLoopAddSource(currentRL, source, bindings.defaultRunLoopMode)

		rlMu.Lock()
		rl = currentRL
		rlActive = true
		rlMu.Unlock()

		initCh <- initResult{
			rootPort:   port,
			notifyPort: notifyPort,
			notifier:   notifier,
		}

		if !stopped.Load() {
			bindings.runLoopRun()
		}

		if bindings.runLoopRemoveSource != nil {
			bindings.runLoopRemoveSource(currentRL, source, bindings.defaultRunLoopMode)
		}

		rlMu.Lock()
		rlActive = false
		rlMu.Unlock()
	})

	res := <-initCh
	if res.err != nil {
		<-loopDone
		if unregisterCB != nil {
			unregisterCB()
		}
		if bindings.closeLibs != nil {
			bindings.closeLibs()
		}
		return nil, nil, res.err
	}

	var stopOnce sync.Once
	stopFn = func() error {
		stopOnce.Do(func() {
			stopped.Store(true)
			stopRunLoop := func() {
				rlMu.Lock()
				if rlActive && rl != 0 {
					bindings.runLoopStop(rl)
				}
				rlMu.Unlock()
			}

			stopRunLoop()
			select {
			case <-loopDone:
				return
			default:
			}

			// Guard against the narrow window where CFRunLoopStop ran before
			// CFRunLoopRun entered its wait state on the dedicated OS thread.
			ticker := time.NewTicker(10 * time.Millisecond)
			defer ticker.Stop()
			for {
				select {
				case <-loopDone:
					return
				case <-ticker.C:
					stopRunLoop()
				}
			}
		})
		return nil
	}

	var cleanupOnce sync.Once
	cleanupFn = func() error {
		var cleanupErr error
		cleanupOnce.Do(func() {
			var errs []error
			if res.notifier != nil && *res.notifier != 0 {
				if kr := bindings.deregisterForSystemPower(res.notifier); kr != 0 {
					errs = append(errs, fmt.Errorf("IODeregisterForSystemPower: kern_return=%d", kr))
				}
			}
			if res.rootPort != 0 {
				rootPort.Store(0)
				if kr := bindings.serviceClose(res.rootPort); kr != 0 {
					errs = append(errs, fmt.Errorf("IOServiceClose: kern_return=%d", kr))
				}
			}
			if res.notifyPort != 0 {
				bindings.notificationPortDestroy(res.notifyPort)
			}
			if unregisterCB != nil {
				unregisterCB()
			}
			if bindings.closeLibs != nil {
				bindings.closeLibs()
			}
			cleanupErr = errors.Join(errs...)
		})
		return cleanupErr
	}

	return stopFn, cleanupFn, nil
}
