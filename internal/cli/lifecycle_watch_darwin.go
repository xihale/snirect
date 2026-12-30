//go:build darwin

package cli

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"sync"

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

type darwinLifecycleWatcher struct {
	events    chan LifecycleEvent
	cancel    context.CancelFunc
	wg        sync.WaitGroup
	closeOnce sync.Once
	stopRoute func() error
}

func startLifecycleWatcher(ctx context.Context) (lifecycleWatcher, error) {
	watchCtx, cancel := context.WithCancel(ctx)
	w := &darwinLifecycleWatcher{
		events: make(chan LifecycleEvent, 16),
		cancel: cancel,
	}

	stopRoute, err := w.startRouteSocket(watchCtx)
	if err != nil {
		cancel()
		close(w.events)
		return nil, fmt.Errorf("darwin PF_ROUTE watcher: %w", err)
	}
	w.stopRoute = stopRoute

	// Native IOKit sleep/wake registration requires CGO; in pure-Go builds we
	// avoid polling and rely on PF_ROUTE interface/route transitions (which
	// macOS also emits as interfaces tear down and reassociate across sleep).
	logger.Control().Debug("macOS PF_ROUTE network watcher active; pure-Go build uses route transitions without power polling")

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
		w.cancel()
		if w.stopRoute != nil {
			closeErr = w.stopRoute()
		}
		w.wg.Wait()
		close(w.events)
	})
	return closeErr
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
