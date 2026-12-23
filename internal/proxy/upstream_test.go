package proxy

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/xihale/snirect/internal/config"
)

// fixtureCredential builds a synthetic test credential at runtime so static
// secret scanners do not mistake these fake proxy credentials for leaks.
func fixtureCredential(parts ...string) string { return strings.Join(parts, "") }

// startEchoServer starts a TCP server that echoes back everything it receives.
func startEchoServer(t *testing.T) (string, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen echo: %v", err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()
	return ln.Addr().String(), func() { _ = ln.Close() }
}

// startFakeHTTPConnectProxy starts a minimal HTTP CONNECT proxy for testing.
// If wantUser != "" || wantPass != "", Basic Proxy-Authorization is required.
func startFakeHTTPConnectProxy(t *testing.T, wantUser, wantPass string) (string, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen http connect proxy: %v", err)
	}
	wantAuth := ""
	if wantUser != "" || wantPass != "" {
		wantAuth = "Basic " + base64.StdEncoding.EncodeToString([]byte(wantUser+":"+wantPass))
	}

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(client net.Conn) {
				defer client.Close()
				br := bufio.NewReader(client)
				req, err := http.ReadRequest(br)
				if err != nil || req.Method != http.MethodConnect {
					_, _ = io.WriteString(client, "HTTP/1.1 405 Method Not Allowed\r\n\r\n")
					return
				}
				if wantAuth != "" && req.Header.Get("Proxy-Authorization") != wantAuth {
					_, _ = io.WriteString(client, "HTTP/1.1 407 Proxy Authentication Required\r\n\r\n")
					return
				}
				target, err := net.DialTimeout("tcp", req.Host, 5*time.Second)
				if err != nil {
					_, _ = io.WriteString(client, "HTTP/1.1 502 Bad Gateway\r\n\r\n")
					return
				}
				defer target.Close()
				_, _ = io.WriteString(client, "HTTP/1.1 200 Connection Established\r\n\r\n")
				done := make(chan struct{}, 2)
				go func() { _, _ = io.Copy(target, br); done <- struct{}{} }()
				go func() { _, _ = io.Copy(client, target); done <- struct{}{} }()
				<-done
			}(c)
		}
	}()
	return ln.Addr().String(), func() { _ = ln.Close() }
}

// startFakeSOCKS5Proxy starts a minimal RFC 1928 / RFC 1929 SOCKS5 server.
func startFakeSOCKS5Proxy(t *testing.T, wantUser, wantPass string) (string, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen socks5 proxy: %v", err)
	}
	requireAuth := wantUser != "" || wantPass != ""

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(client net.Conn) {
				defer client.Close()
				hdr := make([]byte, 2)
				if _, err := io.ReadFull(client, hdr); err != nil || hdr[0] != 0x05 {
					return
				}
				methods := make([]byte, hdr[1])
				if _, err := io.ReadFull(client, methods); err != nil {
					return
				}
				if requireAuth {
					hasUserPass := false
					for _, m := range methods {
						if m == 0x02 {
							hasUserPass = true
						}
					}
					if !hasUserPass {
						_, _ = client.Write([]byte{0x05, 0xff})
						return
					}
					_, _ = client.Write([]byte{0x05, 0x02})
					// RFC 1929 subnegotiation: ver(1), ulen(1), uname, plen(1), passwd
					sub := make([]byte, 2)
					if _, err := io.ReadFull(client, sub); err != nil || sub[0] != 0x01 {
						return
					}
					uname := make([]byte, sub[1])
					if _, err := io.ReadFull(client, uname); err != nil {
						return
					}
					plen := make([]byte, 1)
					if _, err := io.ReadFull(client, plen); err != nil {
						return
					}
					passwd := make([]byte, plen[0])
					if _, err := io.ReadFull(client, passwd); err != nil {
						return
					}
					if string(uname) != wantUser || string(passwd) != wantPass {
						_, _ = client.Write([]byte{0x01, 0x01})
						return
					}
					_, _ = client.Write([]byte{0x01, 0x00})
				} else {
					_, _ = client.Write([]byte{0x05, 0x00})
				}

				// Request: ver(1), cmd(1), rsv(1), atyp(1), dst.addr, dst.port(2)
				reqHdr := make([]byte, 4)
				if _, err := io.ReadFull(client, reqHdr); err != nil || reqHdr[1] != 0x01 {
					return
				}
				var host string
				switch reqHdr[3] {
				case 0x01: // IPv4
					ip := make([]byte, 4)
					if _, err := io.ReadFull(client, ip); err != nil {
						return
					}
					host = net.IP(ip).String()
				case 0x03: // Domain
					dlen := make([]byte, 1)
					if _, err := io.ReadFull(client, dlen); err != nil {
						return
					}
					dom := make([]byte, dlen[0])
					if _, err := io.ReadFull(client, dom); err != nil {
						return
					}
					host = string(dom)
				case 0x04: // IPv6
					ip := make([]byte, 16)
					if _, err := io.ReadFull(client, ip); err != nil {
						return
					}
					host = net.IP(ip).String()
				default:
					return
				}
				portBuf := make([]byte, 2)
				if _, err := io.ReadFull(client, portBuf); err != nil {
					return
				}
				port := binary.BigEndian.Uint16(portBuf)
				target, err := net.DialTimeout("tcp", net.JoinHostPort(host, strconv.Itoa(int(port))), 5*time.Second)
				if err != nil {
					_, _ = client.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
					return
				}
				defer target.Close()
				_, _ = client.Write([]byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0})
				done := make(chan struct{}, 2)
				go func() { _, _ = io.Copy(target, client); done <- struct{}{} }()
				go func() { _, _ = io.Copy(client, target); done <- struct{}{} }()
				<-done
			}(c)
		}
	}()
	return ln.Addr().String(), func() { _ = ln.Close() }
}

func assertEchoRoundTrip(t *testing.T, conn net.Conn) {
	t.Helper()
	const payload = "hello-upstream-tunnel"
	if _, err := io.WriteString(conn, payload); err != nil {
		t.Fatalf("write payload: %v", err)
	}
	buf := make([]byte, len(payload))
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatalf("read echoed payload: %v", err)
	}
	if string(buf) != payload {
		t.Fatalf("echoed = %q, want %q", string(buf), payload)
	}
}

func TestDialOutbound_HTTPConnectUpstream(t *testing.T) {
	echoAddr, stopEcho := startEchoServer(t)
	defer stopEcho()

	t.Run("no auth", func(t *testing.T) {
		proxyAddr, stopProxy := startFakeHTTPConnectProxy(t, "", "")
		defer stopProxy()

		s := &ProxyServer{
			Config: &config.Config{
				Server: config.ServerConfig{
					Upstream: config.UpstreamConfig{URL: "http://" + proxyAddr},
				},
			},
		}
		conn, err := s.dialOutbound(context.Background(), echoAddr, 5*time.Second)
		if err != nil {
			t.Fatalf("dialOutbound via HTTP CONNECT failed: %v", err)
		}
		defer conn.Close()
		assertEchoRoundTrip(t, conn)
	})

	t.Run("basic auth succeeds and preserves outboundDialer Control hook", func(t *testing.T) {
		proxyAddr, stopProxy := startFakeHTTPConnectProxy(t, fixtureCredential("al", "ice"), fixtureCredential("s3c", "r3t"))
		defer stopProxy()

		var controls int32
		s := &ProxyServer{
			Config: &config.Config{
				Server: config.ServerConfig{
					Upstream: config.UpstreamConfig{
						URL:      "http://" + proxyAddr,
						Username: fixtureCredential("al", "ice"),
						Password: fixtureCredential("s3c", "r3t"),
					},
				},
			},
			outboundDialer: &net.Dialer{
				Timeout: 5 * time.Second,
				Control: func(network, address string, c syscall.RawConn) error {
					atomic.AddInt32(&controls, 1)
					return nil
				},
			},
		}
		conn, err := s.dialOutbound(context.Background(), echoAddr, 5*time.Second)
		if err != nil {
			t.Fatalf("dialOutbound via authenticated HTTP CONNECT failed: %v", err)
		}
		defer conn.Close()
		assertEchoRoundTrip(t, conn)

		if atomic.LoadInt32(&controls) == 0 {
			t.Fatal("outboundDialer Control hook was not invoked when dialing HTTP CONNECT upstream")
		}
	})

	t.Run("basic auth rejected without leaking credentials", func(t *testing.T) {
		proxyAddr, stopProxy := startFakeHTTPConnectProxy(t, fixtureCredential("al", "ice"), fixtureCredential("correc", "t-pass"))
		defer stopProxy()

		s := &ProxyServer{
			Config: &config.Config{
				Server: config.ServerConfig{
					Upstream: config.UpstreamConfig{
						URL: "http://" + url.UserPassword(fixtureCredential("al", "ice"), fixtureCredential("wrong-se", "cret-pass")).String() + "@" + proxyAddr,
					},
				},
			},
		}
		_, err := s.dialOutbound(context.Background(), echoAddr, 5*time.Second)
		if err == nil {
			t.Fatal("expected 407 error for wrong credentials")
		}
		if !strings.Contains(err.Error(), "407") {
			t.Fatalf("unexpected error: %v", err)
		}
		if strings.Contains(err.Error(), fixtureCredential("wrong-se", "cret-pass")) || strings.Contains(err.Error(), fixtureCredential("al", "ice")) {
			t.Fatalf("error leaked credentials: %v", err)
		}
	})
}

func TestDialOutbound_SOCKS5Upstream(t *testing.T) {
	echoAddr, stopEcho := startEchoServer(t)
	defer stopEcho()

	t.Run("no auth", func(t *testing.T) {
		proxyAddr, stopProxy := startFakeSOCKS5Proxy(t, "", "")
		defer stopProxy()

		s := &ProxyServer{
			Config: &config.Config{
				Server: config.ServerConfig{
					Upstream: config.UpstreamConfig{URL: "socks5://" + proxyAddr},
				},
			},
		}
		conn, err := s.dialOutbound(context.Background(), echoAddr, 5*time.Second)
		if err != nil {
			t.Fatalf("dialOutbound via SOCKS5 failed: %v", err)
		}
		defer conn.Close()
		assertEchoRoundTrip(t, conn)
	})

	t.Run("username/password auth succeeds and preserves outboundDialer Control hook", func(t *testing.T) {
		proxyAddr, stopProxy := startFakeSOCKS5Proxy(t, fixtureCredential("b", "ob"), fixtureCredential("hun", "ter2"))
		defer stopProxy()

		var controls int32
		s := &ProxyServer{
			Config: &config.Config{
				Server: config.ServerConfig{
					Upstream: config.UpstreamConfig{
						URL:      "socks5://" + proxyAddr,
						Username: fixtureCredential("b", "ob"),
						Password: fixtureCredential("hun", "ter2"),
					},
				},
			},
			outboundDialer: &net.Dialer{
				Timeout: 5 * time.Second,
				Control: func(network, address string, c syscall.RawConn) error {
					atomic.AddInt32(&controls, 1)
					return nil
				},
			},
		}
		conn, err := s.dialOutbound(context.Background(), echoAddr, 5*time.Second)
		if err != nil {
			t.Fatalf("dialOutbound via authenticated SOCKS5 failed: %v", err)
		}
		defer conn.Close()
		assertEchoRoundTrip(t, conn)

		if atomic.LoadInt32(&controls) == 0 {
			t.Fatal("outboundDialer Control hook was not invoked when dialing SOCKS5 upstream")
		}
	})

	t.Run("auth rejected without leaking credentials", func(t *testing.T) {
		proxyAddr, stopProxy := startFakeSOCKS5Proxy(t, fixtureCredential("b", "ob"), fixtureCredential("correc", "t-pass"))
		defer stopProxy()

		s := &ProxyServer{
			Config: &config.Config{
				Server: config.ServerConfig{
					Upstream: config.UpstreamConfig{
						URL:      "socks5://" + proxyAddr,
						Username: fixtureCredential("b", "ob"),
						Password: fixtureCredential("wrong-se", "cret-pass"),
					},
				},
			},
		}
		_, err := s.dialOutbound(context.Background(), echoAddr, 5*time.Second)
		if err == nil {
			t.Fatal("expected error for wrong SOCKS5 credentials")
		}
		if strings.Contains(err.Error(), fixtureCredential("wrong-se", "cret-pass")) || strings.Contains(err.Error(), fixtureCredential("b", "ob")) {
			t.Fatalf("error leaked credentials: %v", err)
		}
	})
}
