//go:build darwin

package cli

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"sync"
	"sync/atomic"
	"unsafe"

	"github.com/ebitengine/purego"
	"github.com/xihale/snirect/internal/logger"
	"golang.org/x/sys/unix"
)

func isNoRouteError(err error) bool {
	return errors.Is(err, unix.ENETUNREACH) ||
		errors.Is(err, unix.EHOSTUNREACH) ||
		errors.Is(err, unix.EAFNOSUPPORT) ||
		errors.Is(err, unix.EADDRNOTAVAIL) ||
		errors.Is(err, unix.ENETDOWN) ||
		errors.Is(err, unix.EHOSTDOWN) ||
		errors.Is(err, unix.EPROTONOSUPPORT)
}

func readSystemDNSConfig(_ ...string) ([]string, error) {
	data, err := os.ReadFile("/etc/resolv.conf")
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	return parseResolvConf(data), nil
}

const (
	ioKitFrameworkPath          = "/System/Library/Frameworks/IOKit.framework/IOKit"
	coreFoundationFrameworkPath = "/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation"
)

var (
	darwinPowerCallbackOnce sync.Once
	darwinPowerCallbackAddr uintptr
	darwinPowerNextID       atomic.Uintptr
	darwinPowerHandlers     sync.Map // map[uintptr]func(uint32, uintptr)
)

func registerDarwinPowerCallback(handler func(messageType uint32, messageArgument uintptr)) (refcon uintptr, cbAddr uintptr, unregister func()) {
	darwinPowerCallbackOnce.Do(func() {
		darwinPowerCallbackAddr = purego.NewCallback(func(refcon uintptr, _ uint32, messageType uint32, messageArgument uintptr) {
			if fn, ok := darwinPowerHandlers.Load(refcon); ok {
				fn.(func(uint32, uintptr))(messageType, messageArgument)
			}
		})
	})

	id := darwinPowerNextID.Add(1)
	darwinPowerHandlers.Store(id, handler)
	return id, darwinPowerCallbackAddr, func() {
		darwinPowerHandlers.Delete(id)
	}
}

type darwinLifecycleWatcher struct {
	events          chan LifecycleEvent
	cancel          context.CancelFunc
	closed          atomic.Bool
	wg              sync.WaitGroup
	closeOnce       sync.Once
	closers         []func() error
	postWaitClosers []func() error
}

func startLifecycleWatcher(ctx context.Context) (lifecycleWatcher, error) {
	return startDarwinLifecycleWatcher(ctx, nil, nil)
}

func startDarwinLifecycleWatcher(
	ctx context.Context,
	startRouteFn func(context.Context, *darwinLifecycleWatcher) (func() error, error),
	startPowerFn func(*darwinLifecycleWatcher) (func() error, func() error, error),
) (lifecycleWatcher, error) {
	watchCtx, cancel := context.WithCancel(ctx)
	w := &darwinLifecycleWatcher{
		events: make(chan LifecycleEvent, 16),
		cancel: cancel,
	}

	if startRouteFn == nil {
		startRouteFn = func(c context.Context, dw *darwinLifecycleWatcher) (func() error, error) {
			return dw.startRouteSocket(c)
		}
	}
	if startPowerFn == nil {
		startPowerFn = func(dw *darwinLifecycleWatcher) (func() error, func() error, error) {
			return dw.startPowerNotifications()
		}
	}

	var errs []error
	started := 0

	if stopRoute, err := startRouteFn(watchCtx, w); err != nil {
		logger.Control().Warn("macOS PF_ROUTE network watcher failed to initialize", "error", err)
		errs = append(errs, fmt.Errorf("darwin PF_ROUTE watcher: %w", err))
	} else {
		w.closers = append(w.closers, stopRoute)
		started++
	}

	if stopPower, cleanupPower, err := startPowerFn(w); err != nil {
		logger.Control().Warn("macOS IOKit power watcher failed to initialize", "error", err)
		errs = append(errs, fmt.Errorf("darwin IOKit power watcher: %w", err))
	} else {
		w.closers = append(w.closers, stopPower)
		if cleanupPower != nil {
			w.postWaitClosers = append(w.postWaitClosers, cleanupPower)
		}
		started++
	}

	if started == 0 {
		cancel()
		close(w.events)
		return nil, errors.Join(errs...)
	}

	go func() {
		<-watchCtx.Done()
		_ = w.Close()
	}()

	return w, nil
}

func (w *darwinLifecycleWatcher) Events() <-chan LifecycleEvent {
	return w.events
}

func (w *darwinLifecycleWatcher) Close() error {
	var closeErr error
	w.closeOnce.Do(func() {
		w.closed.Store(true)
		w.cancel()

		var errs []error
		for _, fn := range w.closers {
			if err := fn(); err != nil {
				errs = append(errs, err)
			}
		}
		w.wg.Wait()
		for _, fn := range w.postWaitClosers {
			if err := fn(); err != nil {
				errs = append(errs, err)
			}
		}
		close(w.events)
		closeErr = errors.Join(errs...)
	})
	return closeErr
}

func (w *darwinLifecycleWatcher) startPowerNotifications() (func() error, func() error, error) {
	bindings, err := loadDarwinPowerBindings()
	if err != nil {
		return nil, nil, err
	}
	return startDarwinPowerLoop(w.events, &w.closed, &w.wg, bindings, registerDarwinPowerCallback)
}

func loadDarwinPowerBindings() (darwinPowerBindings, error) {
	iokitLib, err := purego.Dlopen(ioKitFrameworkPath, purego.RTLD_LAZY|purego.RTLD_LOCAL)
	if err != nil {
		return darwinPowerBindings{}, fmt.Errorf("dlopen IOKit: %w", err)
	}

	cfLib, err := purego.Dlopen(coreFoundationFrameworkPath, purego.RTLD_LAZY|purego.RTLD_LOCAL)
	if err != nil {
		_ = purego.Dlclose(iokitLib)
		return darwinPowerBindings{}, fmt.Errorf("dlopen CoreFoundation: %w", err)
	}

	closeLibs := func() {
		_ = purego.Dlclose(cfLib)
		_ = purego.Dlclose(iokitLib)
	}

	var b darwinPowerBindings
	b.closeLibs = closeLibs

	if err := registerSymbol(&b.registerForSystemPower, iokitLib, "IORegisterForSystemPower"); err != nil {
		closeLibs()
		return darwinPowerBindings{}, err
	}
	if err := registerSymbol(&b.deregisterForSystemPower, iokitLib, "IODeregisterForSystemPower"); err != nil {
		closeLibs()
		return darwinPowerBindings{}, err
	}
	if err := registerSymbol(&b.allowPowerChange, iokitLib, "IOAllowPowerChange"); err != nil {
		closeLibs()
		return darwinPowerBindings{}, err
	}
	if err := registerSymbol(&b.serviceClose, iokitLib, "IOServiceClose"); err != nil {
		closeLibs()
		return darwinPowerBindings{}, err
	}
	if err := registerSymbol(&b.notificationPortGetRunLoopSource, iokitLib, "IONotificationPortGetRunLoopSource"); err != nil {
		closeLibs()
		return darwinPowerBindings{}, err
	}
	if err := registerSymbol(&b.notificationPortDestroy, iokitLib, "IONotificationPortDestroy"); err != nil {
		closeLibs()
		return darwinPowerBindings{}, err
	}

	if err := registerSymbol(&b.runLoopGetCurrent, cfLib, "CFRunLoopGetCurrent"); err != nil {
		closeLibs()
		return darwinPowerBindings{}, err
	}
	if err := registerSymbol(&b.runLoopAddSource, cfLib, "CFRunLoopAddSource"); err != nil {
		closeLibs()
		return darwinPowerBindings{}, err
	}
	if err := registerSymbol(&b.runLoopRemoveSource, cfLib, "CFRunLoopRemoveSource"); err != nil {
		closeLibs()
		return darwinPowerBindings{}, err
	}
	if err := registerSymbol(&b.runLoopRun, cfLib, "CFRunLoopRun"); err != nil {
		closeLibs()
		return darwinPowerBindings{}, err
	}
	if err := registerSymbol(&b.runLoopStop, cfLib, "CFRunLoopStop"); err != nil {
		closeLibs()
		return darwinPowerBindings{}, err
	}

	modeSym, err := purego.Dlsym(cfLib, "kCFRunLoopDefaultMode")
	if err != nil {
		closeLibs()
		return darwinPowerBindings{}, fmt.Errorf("dlsym kCFRunLoopDefaultMode: %w", err)
	}
	b.defaultRunLoopMode = derefUintptr(modeSym)
	if b.defaultRunLoopMode == 0 {
		closeLibs()
		return darwinPowerBindings{}, errors.New("kCFRunLoopDefaultMode resolved to nil")
	}

	return b, nil
}

func registerSymbol(fptr any, lib uintptr, name string) error {
	sym, err := purego.Dlsym(lib, name)
	if err != nil {
		return fmt.Errorf("dlsym %s: %w", name, err)
	}
	purego.RegisterFunc(fptr, sym)
	return nil
}

// derefUintptr reads a pointer-sized global variable exported by a C library
// (such as CoreFoundation's kCFRunLoopDefaultMode CFStringRef) from its dlsym
// address.
func derefUintptr(symAddr uintptr) uintptr {
	ptr := *(*unsafe.Pointer)(unsafe.Pointer(&symAddr))
	return *(*uintptr)(ptr)
}

func (w *darwinLifecycleWatcher) startRouteSocket(ctx context.Context) (func() error, error) {
	rtFD, err := unix.Socket(unix.AF_ROUTE, unix.SOCK_RAW, unix.AF_UNSPEC)
	if err != nil {
		return nil, fmt.Errorf("socket(AF_ROUTE): %w", err)
	}
	unix.CloseOnExec(rtFD)
	if err := unix.SetNonblock(rtFD, true); err != nil {
		_ = unix.Close(rtFD)
		return nil, fmt.Errorf("setnonblock(AF_ROUTE): %w", err)
	}

	var pipeFDs [2]int
	if err := unix.Pipe(pipeFDs[:]); err != nil {
		_ = unix.Close(rtFD)
		return nil, fmt.Errorf("pipe: %w", err)
	}
	wakeR, wakeW := pipeFDs[0], pipeFDs[1]
	unix.CloseOnExec(wakeR)
	unix.CloseOnExec(wakeW)
	_ = unix.SetNonblock(wakeR, true)
	_ = unix.SetNonblock(wakeW, true)

	var stopOnce sync.Once
	stopFn := func() error {
		stopOnce.Do(func() {
			_, _ = unix.Write(wakeW, []byte{1})
		})
		return nil
	}

	w.wg.Go(func() {
		defer func() {
			_ = unix.Close(rtFD)
			_ = unix.Close(wakeR)
			_ = unix.Close(wakeW)
		}()

		buf := make([]byte, 16*1024)
		pollFDs := []unix.PollFd{
			{Fd: int32(rtFD), Events: unix.POLLIN},
			{Fd: int32(wakeR), Events: unix.POLLIN},
		}

		for {
			if ctx.Err() != nil {
				return
			}
			pollFDs[0].Revents = 0
			pollFDs[1].Revents = 0

			_, err := unix.Poll(pollFDs, -1)
			if err != nil {
				if errors.Is(err, unix.EINTR) {
					continue
				}
				return
			}

			if pollFDs[1].Revents != 0 {
				return
			}
			if pollFDs[0].Revents&(unix.POLLERR|unix.POLLHUP|unix.POLLNVAL) != 0 {
				return
			}
			if pollFDs[0].Revents&unix.POLLIN == 0 {
				continue
			}

			for {
				n, rerr := unix.Read(rtFD, buf)
				if rerr != nil {
					if errors.Is(rerr, unix.EAGAIN) || errors.Is(rerr, unix.EWOULDBLOCK) {
						break
					}
					if errors.Is(rerr, unix.EINTR) {
						continue
					}
					return
				}
				if n <= 0 {
					break
				}
				if hasRelevantDarwinRouteEvent(buf[:n]) {
					sendLifecycleEvent(w.events, EventNetworkChange)
				}
			}
		}
	})

	return stopFn, nil
}

func hasRelevantDarwinRouteEvent(raw []byte) bool {
	for len(raw) >= 4 {
		msgLen := int(binary.LittleEndian.Uint16(raw[0:2]))
		if msgLen < 4 || msgLen > len(raw) {
			break
		}
		version := raw[2]
		msgType := raw[3]
		if version == unix.RTM_VERSION {
			switch msgType {
			case unix.RTM_ADD, unix.RTM_DELETE, unix.RTM_CHANGE,
				unix.RTM_NEWADDR, unix.RTM_DELADDR,
				unix.RTM_IFINFO:
				return true
			}
		}
		raw = raw[msgLen:]
	}
	return false
}
