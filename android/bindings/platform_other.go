//go:build !android

// Non-Android stubs for the platform seam. The real implementations live in
// platform_android.go (build-tagged to GOOS=android by filename). These stubs
// exist only so `go build ./...` on a host (linux/darwin) for tooling/editor
// support type-checks — StartEngine is never actually invoked off-Android
// (gomobile bind, the sole caller, runs with GOOS=android).

package core

import (
	"fmt"
	"net"
	"time"

	"github.com/xihale/snirect/internal/keepalive"
)

// newTunFile is unreachable off-Android; returning an error lets host builds
// type-check. StartEngine would fail loudly at runtime if ever called here,
// but that path is impossible (gomobile is the only caller).
func newTunFile(fd int) (tunFile, error) {
	return nil, fmt.Errorf("newTunFile is android-only")
}

// bypassDialer returns a plain outbound proxy dialer with keepalive disabled
// off-Android (no VpnService.protect to call). Unreachable in practice; exists
// for host type-checking and keepalive profile tests.
func bypassDialer(cb EngineCallbacks) *net.Dialer {
	return keepalive.NewNoKeepAliveDialer(30 * time.Second)
}

// dnsBypassDialer returns a plain DNS dialer with keepalive disabled
// off-Android. Exists for host type-checking and keepalive profile tests.
func dnsBypassDialer(cb EngineCallbacks) *net.Dialer {
	return keepalive.NewNoKeepAliveDialer(30 * time.Second)
}
