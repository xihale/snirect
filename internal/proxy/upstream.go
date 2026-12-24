package proxy

import (
	"bufio"
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/xihale/snirect/internal/config"
	"github.com/xihale/snirect/internal/keepalive"
	xproxy "golang.org/x/net/proxy"
)

// bufferedConn preserves any bytes already read into a bufio.Reader during the
// HTTP CONNECT handshake before handing the underlying TCP stream to callers.
type bufferedConn struct {
	net.Conn
	r io.Reader
}

func (c *bufferedConn) Read(p []byte) (int, error) {
	return c.r.Read(p)
}

// DialOutbound dials targetAddr directly using baseDialer, or tunnels through
// upstream when upstream.Enabled() is true. Any Control/KeepAlive hooks on
// baseDialer (such as mobile VpnService.protect) are preserved.
func DialOutbound(ctx context.Context, baseDialer *net.Dialer, upstream config.UpstreamConfig, targetAddr string, timeout time.Duration) (net.Conn, error) {
	if baseDialer == nil {
		if timeout <= 0 {
			timeout = 30 * time.Second
		}
		baseDialer = keepalive.NewOutboundDialer(timeout)
	} else if timeout > 0 {
		d := *baseDialer
		d.Timeout = timeout
		baseDialer = &d
	}

	if upstream.Enabled() {
		scheme, proxyAddr, username, password, err := upstream.Parsed()
		if err != nil {
			return nil, fmt.Errorf("invalid upstream proxy config: %w", err)
		}
		return dialUpstream(ctx, baseDialer, scheme, proxyAddr, targetAddr, username, password, timeout)
	}
	return baseDialer.DialContext(ctx, "tcp", targetAddr)
}

func dialUpstream(ctx context.Context, baseDialer *net.Dialer, scheme, proxyAddr, targetAddr, username, password string, timeout time.Duration) (net.Conn, error) {
	switch scheme {
	case "http":
		return dialHTTPConnect(ctx, baseDialer, proxyAddr, targetAddr, username, password, timeout)
	case "socks5":
		return dialSOCKS5(ctx, baseDialer, proxyAddr, targetAddr, username, password)
	default:
		return nil, fmt.Errorf("unsupported upstream proxy scheme %q", scheme)
	}
}

func dialHTTPConnect(ctx context.Context, baseDialer *net.Dialer, proxyAddr, targetAddr, username, password string, timeout time.Duration) (net.Conn, error) {
	conn, err := baseDialer.DialContext(ctx, "tcp", proxyAddr)
	if err != nil {
		return nil, fmt.Errorf("upstream HTTP proxy dial failed (%s): %w", proxyAddr, err)
	}

	// Bound the CONNECT handshake to ctx deadline / dial timeout.
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	deadline := time.Now().Add(timeout)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
		deadline = ctxDeadline
	}
	_ = conn.SetDeadline(deadline)

	// Cancel handshake promptly if ctx is cancelled mid-flight.
	stopCancel := context.AfterFunc(ctx, func() {
		_ = conn.SetDeadline(time.Now())
	})
	defer stopCancel()

	var reqBuf strings.Builder
	reqBuf.WriteString("CONNECT ")
	reqBuf.WriteString(targetAddr)
	reqBuf.WriteString(" HTTP/1.1\r\nHost: ")
	reqBuf.WriteString(targetAddr)
	reqBuf.WriteString("\r\n")
	if username != "" || password != "" {
		cred := base64.StdEncoding.EncodeToString([]byte(username + ":" + password))
		reqBuf.WriteString("Proxy-Authorization: Basic ")
		reqBuf.WriteString(cred)
		reqBuf.WriteString("\r\n")
	}
	reqBuf.WriteString("\r\n")

	if _, err := io.WriteString(conn, reqBuf.String()); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("upstream HTTP CONNECT write failed: %w", err)
	}

	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("upstream HTTP CONNECT response failed: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		_ = resp.Body.Close()
		_ = conn.Close()
		return nil, fmt.Errorf("upstream HTTP CONNECT rejected: %s", resp.Status)
	}

	// Clear handshake deadline before returning the live tunnel.
	if !stopCancel() {
		// Context was already cancelled while completing handshake.
		_ = conn.Close()
		return nil, ctx.Err()
	}
	_ = conn.SetDeadline(time.Time{})

	if br.Buffered() > 0 {
		return &bufferedConn{Conn: conn, r: br}, nil
	}
	return conn, nil
}

func dialSOCKS5(ctx context.Context, baseDialer *net.Dialer, proxyAddr, targetAddr, username, password string) (net.Conn, error) {
	var auth *xproxy.Auth
	if username != "" || password != "" {
		auth = &xproxy.Auth{
			User:     username,
			Password: password,
		}
	}

	dialer, err := xproxy.SOCKS5("tcp", proxyAddr, auth, baseDialer)
	if err != nil {
		return nil, fmt.Errorf("upstream SOCKS5 setup failed (%s): %w", proxyAddr, err)
	}

	var conn net.Conn
	if cd, ok := dialer.(xproxy.ContextDialer); ok {
		conn, err = cd.DialContext(ctx, "tcp", targetAddr)
	} else {
		conn, err = dialer.Dial("tcp", targetAddr)
	}
	if err != nil {
		return nil, fmt.Errorf("upstream SOCKS5 dial failed (%s): %w", proxyAddr, sanitizeAuthError(err, username, password))
	}
	return conn, nil
}

func sanitizeAuthError(err error, username, password string) error {
	if err == nil {
		return nil
	}
	msg := err.Error()
	changed := false
	if password != "" && strings.Contains(msg, password) {
		msg = strings.ReplaceAll(msg, password, "***")
		changed = true
	}
	if username != "" && strings.Contains(msg, username) {
		msg = strings.ReplaceAll(msg, username, "***")
		changed = true
	}
	if !changed {
		return err
	}
	return fmt.Errorf("%s", msg)
}
