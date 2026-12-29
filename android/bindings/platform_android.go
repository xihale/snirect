package core

import (
	"fmt"
	"net"
	"os"
	"time"

	"github.com/xihale/snirect/internal/keepalive"
	"golang.org/x/sys/unix"
)

// newTunFile wraps a VpnService.establish() file descriptor for the gVisor
// netstack to read/write.
//
// os.NewFile TAKES OWNERSHIP of the fd it is given (Close + a GC finalizer
// both syscall.Close it). The host ParcelFileDescriptor also owns the original
// fd and closes it on teardown. Wrapping the host fd directly therefore
// double-closes: after disconnect the kernel may recycle that number for the
// next TUN, and the leftover *os.File finalizer then closes the new interface
// — a native crash on "disconnect, then start".
//
// Dup gives Go a private fd. The host still closes the original; we close the
// dup in netstackBridge.Close. The two closes are independent.
//
// The file is build-tagged to GOOS=android by filename. The off-Android stub
// in platform_other.go exists so host `go build ./...` type-checks;
// StartEngine is never actually invoked off-Android (gomobile bind is the only
// caller).
func newTunFile(fd int) (tunFile, error) {
	nfd, err := unix.FcntlInt(uintptr(fd), unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("dup tun fd %d: %w", fd, err)
	}
	f := os.NewFile(uintptr(nfd), "tun-android")
	if f == nil {
		_ = unix.Close(nfd)
		return nil, fmt.Errorf("invalid tun fd %d", nfd)
	}
	return f, nil
}

// bypassDialer returns a *net.Dialer whose outbound proxy sockets are routed
// through VpnService.protect(fd) so they escape the VPN's own TUN, with TCP
// keepalive disabled to avoid mobile radio wakeups (relying on
// androidIdleTimeout and lifecycle hooks to tear down idle tunnels).
func bypassDialer(cb EngineCallbacks) *net.Dialer {
	return newProtectedDialer(cb, keepalive.NewNoKeepAliveDialer(30*time.Second))
}

// dnsBypassDialer returns a *net.Dialer whose DNS upstream sockets are routed
// through VpnService.protect(fd) with TCP keepalive disabled so pooled idle
// DNS sockets do not wake the radio.
func dnsBypassDialer(cb EngineCallbacks) *net.Dialer {
	return newProtectedDialer(cb, keepalive.NewNoKeepAliveDialer(30*time.Second))
}
