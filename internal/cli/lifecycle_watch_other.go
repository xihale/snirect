//go:build !linux && !windows && !darwin

package cli

import (
	"context"
	"errors"
)

func startLifecycleWatcher(context.Context) (lifecycleWatcher, error) {
	return nil, errors.New("OS lifecycle event watcher not supported on this platform")
}
