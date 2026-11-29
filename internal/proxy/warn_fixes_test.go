package proxy

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/xihale/snirect/internal/config"
	"github.com/xihale/snirect/internal/rules"
)

type staticIPResolver struct {
	ip string
}

func (r staticIPResolver) Resolve(_ context.Context, _ string, _ net.IP) (string, error) {
	return r.ip, nil
}
func (r staticIPResolver) Invalidate(string) {}
func (r staticIPResolver) Close() error      { return nil }

func TestSinkholeIP_FailsFastWithoutDial(t *testing.T) {
	for _, sinkhole := range []string{"0.0.0.0", "::"} {
		t.Run(sinkhole, func(t *testing.T) {
			var dialCount atomic.Int32
			dialer := &net.Dialer{
				Timeout: 2 * time.Second,
				Control: func(network, address string, c syscall.RawConn) error {
					dialCount.Add(1)
					return nil
				},
			}
			s := &ProxyServer{
				Config:         &config.Config{},
				Rules:          rules.NewRules(),
				Resolver:       staticIPResolver{ip: sinkhole},
				outboundDialer: dialer,
			}

			// 1. connectToRemote must reject unspecified IP with errSinkholeIP and never dial.
			conn, err := s.connectToRemote(
				context.Background(),
				"ads.example.com",
				"443",
				"127.0.0.1:54321",
				"ads.example.com",
				"ads.example.com",
				[]string{"http/1.1"},
			)
			if conn != nil {
				_ = conn.Close()
				t.Fatalf("expected nil conn for sinkhole IP %s", sinkhole)
			}
			if !errors.Is(err, errSinkholeIP) {
				t.Fatalf("expected errSinkholeIP for %s, got: %v", sinkhole, err)
			}
			if dialCount.Load() != 0 {
				t.Fatalf("expected 0 dial attempts for sinkhole IP %s, got %d", sinkhole, dialCount.Load())
			}

			// 2. directTunnel must close clientConn immediately and never dial.
			c1, c2 := net.Pipe()
			defer c2.Close()
			done := make(chan struct{})
			go func() {
				s.directTunnel(context.Background(), c1, "ads.example.com", "443")
				close(done)
			}()
			select {
			case <-done:
			case <-time.After(2 * time.Second):
				t.Fatalf("directTunnel did not return promptly for sinkhole IP %s", sinkhole)
			}
			if dialCount.Load() != 0 {
				t.Fatalf("expected 0 dial attempts in directTunnel for %s, got %d", sinkhole, dialCount.Load())
			}
			buf := make([]byte, 1)
			if _, err := c2.Read(buf); err == nil {
				t.Fatalf("expected peer side of pipe to see EOF/closed after sinkhole rejection")
			}
		})
	}
}

func TestIsExpectedClientHandshakeAbort(t *testing.T) {
	expected := []struct {
		name string
		err  error
	}{
		{"eof", io.EOF},
		{"unexpected_eof", io.ErrUnexpectedEOF},
		{"wrapped_eof", fmt.Errorf("handshake: %w", io.EOF)},
		{"econnreset", syscall.ECONNRESET},
		{"epipe", syscall.EPIPE},
		{"op_error_econnreset", &net.OpError{Op: "read", Net: "tcp", Err: syscall.ECONNRESET}},
		{"string_reset", errors.New("read tcp 127.0.0.1:1234: connection reset by peer")},
		{"string_broken_pipe", errors.New("write tcp 127.0.0.1:1234: broken pipe")},
	}
	for _, tc := range expected {
		if !isExpectedClientHandshakeAbort(tc.err) {
			t.Errorf("%s: expected isExpectedClientHandshakeAbort(%v) == true", tc.name, tc.err)
		}
	}

	unexpected := []struct {
		name string
		err  error
	}{
		{"nil", nil},
		{"tls_record_error", errors.New("tls: first record does not look like a TLS handshake")},
		{"bad_cert_alert", errors.New("remote error: tls: bad certificate")},
		{"deadline", context.DeadlineExceeded},
		{"upstream_cert_rejected", errors.New("upstream certificate rejected")},
	}
	for _, tc := range unexpected {
		if isExpectedClientHandshakeAbort(tc.err) {
			t.Errorf("%s: expected isExpectedClientHandshakeAbort(%v) == false", tc.name, tc.err)
		}
	}
}
