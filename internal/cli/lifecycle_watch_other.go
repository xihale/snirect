//go:build !linux && !windows && !darwin

package cli

import (
	"context"
	"errors"
	"os"
	"syscall"
)

func startLifecycleWatcher(context.Context) (lifecycleWatcher, error) {
	return nil, errors.New("OS lifecycle event watcher not supported on this platform")
}

func isNoRouteError(err error) bool {
	return errors.Is(err, syscall.ENETUNREACH) ||
		errors.Is(err, syscall.EHOSTUNREACH) ||
		errors.Is(err, syscall.EAFNOSUPPORT) ||
		errors.Is(err, syscall.EADDRNOTAVAIL)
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
