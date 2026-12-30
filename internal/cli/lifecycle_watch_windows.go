//go:build windows

package cli

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"unsafe"

	"github.com/xihale/snirect/internal/logger"
	"golang.org/x/sys/windows"
)

func isNoRouteError(err error) bool {
	return errors.Is(err, windows.WSAENETUNREACH) ||
		errors.Is(err, windows.WSAEHOSTUNREACH) ||
		errors.Is(err, windows.WSAEAFNOSUPPORT) ||
		errors.Is(err, windows.WSAEADDRNOTAVAIL) ||
		errors.Is(err, windows.WSAENETDOWN) ||
		errors.Is(err, windows.WSAEHOSTDOWN) ||
		errors.Is(err, windows.WSAEPROTONOSUPPORT)
}

func readSystemDNSConfig(activeIfaces ...string) ([]string, error) {
	if len(activeIfaces) == 0 {
		return nil, nil
	}

	var bufLen uint32 = 16 * 1024
	var buf []byte
	var lastErr error
	for range 4 {
		if bufLen == 0 {
			return nil, nil
		}
		buf = make([]byte, bufLen)
		lastErr = windows.GetAdaptersAddresses(
			windows.AF_UNSPEC,
			0,
			0,
			(*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0])),
			&bufLen,
		)
		if lastErr == nil {
			break
		}
		if errors.Is(lastErr, windows.ERROR_BUFFER_OVERFLOW) {
			continue
		}
		return nil, lastErr
	}
	if lastErr != nil {
		return nil, lastErr
	}
	if len(buf) == 0 {
		return nil, nil
	}

	var entries []string
	for aa := (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0])); aa != nil; aa = aa.Next {
		if aa.OperStatus != windows.IfOperStatusUp || aa.IfType == windows.IF_TYPE_SOFTWARE_LOOPBACK {
			continue
		}
		friendlyName := windows.UTF16PtrToString(aa.FriendlyName)
		if !slices.Contains(activeIfaces, friendlyName) {
			continue
		}
		if suffix := strings.TrimSpace(strings.ToLower(windows.UTF16PtrToString(aa.DnsSuffix))); suffix != "" {
			entries = append(entries, "suffix:"+friendlyName+":"+suffix)
		}
		for dns := aa.FirstDnsServerAddress; dns != nil; dns = dns.Next {
			rawIP := dns.Address.IP()
			if ip, ok := netip.AddrFromSlice(rawIP); ok {
				entries = append(entries, "ns:"+friendlyName+":"+ip.Unmap().String())
			}
		}
	}
	slices.Sort(entries)
	return slices.Compact(entries), nil
}

const (
	deviceNotifyCallback   = 2
	pbtAPMSuspend          = 0x0004
	pbtAPMResumeAutomatic  = 0x0012
	afUnspec               = 0
	mibInitialNotification = 3
)

var (
	modPowrprof                                = windows.NewLazySystemDLL("powrprof.dll")
	procPowerRegisterSuspendResumeNotification = modPowrprof.NewProc("PowerRegisterSuspendResumeNotification")
	procPowerUnregisterSuspendResume           = modPowrprof.NewProc("PowerUnregisterSuspendResumeNotification")

	modIphlpapi                 = windows.NewLazySystemDLL("iphlpapi.dll")
	procNotifyIpInterfaceChange = modIphlpapi.NewProc("NotifyIpInterfaceChange")
	procCancelMibChangeNotify2  = modIphlpapi.NewProc("CancelMibChangeNotify2")
)

type deviceNotifySubscribeParameters struct {
	Callback uintptr
	Context  uintptr
}

type windowsLifecycleWatcher struct {
	events      chan LifecycleEvent
	cancel      context.CancelFunc
	closed      atomic.Bool
	closeOnce   sync.Once
	powerParams deviceNotifySubscribeParameters
	powerHandle uintptr
	netHandle   windows.Handle
}

func startLifecycleWatcher(ctx context.Context) (lifecycleWatcher, error) {
	watchCtx, cancel := context.WithCancel(ctx)
	w := &windowsLifecycleWatcher{
		events: make(chan LifecycleEvent, 16),
		cancel: cancel,
	}

	var errs []error
	started := 0

	if err := w.registerPowerNotifications(); err != nil {
		logger.Control().Warn("Windows suspend/resume power notifications failed to register", "error", err)
		errs = append(errs, fmt.Errorf("power notifications: %w", err))
	} else {
		started++
	}

	if err := w.registerNetworkNotifications(); err != nil {
		logger.Control().Warn("Windows IP interface change notifications failed to register", "error", err)
		errs = append(errs, fmt.Errorf("network notifications: %w", err))
	} else {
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

func (w *windowsLifecycleWatcher) registerPowerNotifications() error {
	if err := procPowerRegisterSuspendResumeNotification.Find(); err != nil {
		return err
	}
	if err := procPowerUnregisterSuspendResume.Find(); err != nil {
		return err
	}

	cb := windows.NewCallback(func(_, eventType, _ uintptr) uintptr {
		if w.closed.Load() {
			return 0
		}
		switch eventType {
		case pbtAPMSuspend:
			sendLifecycleEvent(w.events, EventSleep)
		case pbtAPMResumeAutomatic:
			sendLifecycleEvent(w.events, EventWake)
		}
		return 0
	})

	w.powerParams = deviceNotifySubscribeParameters{
		Callback: cb,
		Context:  0,
	}

	var handle uintptr
	r1, _, _ := procPowerRegisterSuspendResumeNotification.Call(
		deviceNotifyCallback,
		uintptr(unsafe.Pointer(&w.powerParams)),
		uintptr(unsafe.Pointer(&handle)),
	)
	if r1 != 0 {
		return windows.Errno(r1)
	}
	w.powerHandle = handle
	return nil
}

func (w *windowsLifecycleWatcher) registerNetworkNotifications() error {
	if err := procNotifyIpInterfaceChange.Find(); err != nil {
		return err
	}
	if err := procCancelMibChangeNotify2.Find(); err != nil {
		return err
	}

	cb := windows.NewCallback(func(_, _, notificationType uintptr) uintptr {
		if w.closed.Load() {
			return 0
		}
		if notificationType != mibInitialNotification {
			sendLifecycleEvent(w.events, EventNetworkChange)
		}
		return 0
	})

	var handle windows.Handle
	r1, _, _ := procNotifyIpInterfaceChange.Call(
		afUnspec,
		cb,
		0,
		0, // InitialNotification = FALSE
		uintptr(unsafe.Pointer(&handle)),
	)
	if r1 != 0 {
		return windows.Errno(r1)
	}
	w.netHandle = handle
	return nil
}

func (w *windowsLifecycleWatcher) Events() <-chan LifecycleEvent {
	return w.events
}

func (w *windowsLifecycleWatcher) Close() error {
	var closeErr error
	w.closeOnce.Do(func() {
		w.closed.Store(true)
		w.cancel()

		var errs []error
		if w.powerHandle != 0 {
			r1, _, _ := procPowerUnregisterSuspendResume.Call(w.powerHandle)
			if r1 != 0 {
				errs = append(errs, fmt.Errorf("PowerUnregisterSuspendResumeNotification: %w", windows.Errno(r1)))
			}
			w.powerHandle = 0
		}
		if w.netHandle != 0 {
			r1, _, _ := procCancelMibChangeNotify2.Call(uintptr(w.netHandle))
			if r1 != 0 {
				errs = append(errs, fmt.Errorf("CancelMibChangeNotify2: %w", windows.Errno(r1)))
			}
			w.netHandle = 0
		}
		close(w.events)
		closeErr = errors.Join(errs...)
	})
	return closeErr
}
