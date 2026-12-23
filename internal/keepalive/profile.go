package keepalive

import (
	"net"
	"time"
)

// Disabled disables TCP keepalive on net.Dialer and net.ListenConfig.
//
// In Go 1.23+, a zero net.KeepAliveConfig (Enable: false) falls back to the
// legacy KeepAlive field, where KeepAlive == 0 enables Go's 15-second default.
// Setting KeepAlive to Disabled (-1) explicitly turns off TCP keepalive.
const Disabled time.Duration = -1

// OutboundProxy is the long-idle keepalive profile for outbound proxy tunnels.
// It stays silent through the default 5-minute idle window, then probes every
// 60 seconds up to 3 times to detect silently dropped NAT mappings on
// long-lived tunnels.
var OutboundProxy = net.KeepAliveConfig{
	Enable:   true,
	Idle:     5 * time.Minute,
	Interval: 60 * time.Second,
	Count:    3,
}

// NewOutboundDialer returns a net.Dialer configured with the long-idle
// outbound proxy keepalive profile.
func NewOutboundDialer(timeout time.Duration) *net.Dialer {
	return &net.Dialer{
		Timeout:         timeout,
		KeepAliveConfig: OutboundProxy,
	}
}

// NewNoKeepAliveDialer returns a net.Dialer with TCP keepalive disabled,
// suitable for loopback hops, pooled DNS upstreams, and short-lived requests.
func NewNoKeepAliveDialer(timeout time.Duration) *net.Dialer {
	return &net.Dialer{
		Timeout:   timeout,
		KeepAlive: Disabled,
	}
}

// NewNoKeepAliveListenConfig returns a net.ListenConfig with TCP keepalive
// disabled on accepted sockets, suitable for local proxy listeners.
func NewNoKeepAliveListenConfig() net.ListenConfig {
	return net.ListenConfig{
		KeepAlive: Disabled,
	}
}
