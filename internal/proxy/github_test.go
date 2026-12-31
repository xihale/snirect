package proxy

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xihale/snirect/internal/config"
	"github.com/xihale/snirect/internal/rules"
)

func TestIsGitHubHTTPHost(t *testing.T) {
	for _, h := range []string{"github.com", "www.github.com", "codeload.github.com", "GITHUB.COM"} {
		if !isGitHubHTTPHost(h) {
			t.Errorf("isGitHubHTTPHost(%q) = false", h)
		}
	}
	for _, h := range []string{"api.github.com", "raw.githubusercontent.com", "example.com", ""} {
		if isGitHubHTTPHost(h) {
			t.Errorf("isGitHubHTTPHost(%q) = true", h)
		}
	}
}

func TestIsCodeloadBlobPath(t *testing.T) {
	yes := []string{
		"/owner/repo/tar.gz/refs/tags/v1.0",
		"/owner/repo/zip/refs/heads/main",
		"/owner/repo/legacy.tar.gz/deadbeef",
		"/a/b/tarball/main",
	}
	for _, p := range yes {
		if !isCodeloadBlobPath(p) {
			t.Errorf("isCodeloadBlobPath(%q) = false", p)
		}
	}
	no := []string{
		"/owner/repo",
		"/owner/repo/archive/v1.0/repo-v1.0.tar.gz",
		"/owner/repo/releases/download/v1.0/file.tar.xz",
		"/login",
		"/",
		"",
	}
	for _, p := range no {
		if isCodeloadBlobPath(p) {
			t.Errorf("isCodeloadBlobPath(%q) = true", p)
		}
	}
}

func TestInternableRedirect(t *testing.T) {
	cases := []struct {
		loc  string
		host string
		path string
		ok   bool
	}{
		{
			"https://codeload.github.com/owner/repo/tar.gz/refs/tags/v1.0",
			"codeload.github.com", "/owner/repo/tar.gz/refs/tags/v1.0", true,
		},
		{
			"https://github.com/owner/repo/tar.gz/refs/tags/v1.0",
			"codeload.github.com", "/owner/repo/tar.gz/refs/tags/v1.0", true,
		},
		{
			"https://objects.githubusercontent.com/blob/1?sig=1",
			"objects.githubusercontent.com", "/blob/1?sig=1", true,
		},
		{"https://github.com/owner/repo", "", "", false},
		{"https://github.com/login", "", "", false},
		{"/relative", "", "", false},
		{"", "", "", false},
	}
	for _, tc := range cases {
		host, path, ok := internableRedirect(tc.loc)
		if ok != tc.ok || host != tc.host || path != tc.path {
			t.Errorf("internableRedirect(%q) = (%q, %q, %v), want (%q, %q, %v)",
				tc.loc, host, path, ok, tc.host, tc.path, tc.ok)
		}
	}
}

func TestInternableRequest(t *testing.T) {
	host, path, ok := internableRequest("github.com", "/owner/repo/archive/v1.0/repo-v1.0.tar.gz")
	if ok {
		t.Errorf("archive URL should 302 via github.com, not intern immediately, got %s %s", host, path)
	}
	host, path, ok = internableRequest("github.com", "/owner/repo/tar.gz/refs/tags/v1.0")
	if !ok || host != "codeload.github.com" || path != "/owner/repo/tar.gz/refs/tags/v1.0" {
		t.Errorf("broken 301 target: got (%q, %q, %v)", host, path, ok)
	}
	if _, _, ok := internableRequest("codeload.github.com", "/owner/repo/tar.gz/refs/tags/v1.0"); ok {
		t.Error("direct codeload blob should pass through the existing empty-SNI hop")
	}
	if _, _, ok := internableRequest("github.com", "/owner/repo"); ok {
		t.Error("repo HTML should not intern")
	}
}

func TestEffectiveIdleTimeout(t *testing.T) {
	ps := &ProxyServer{}
	if got := ps.effectiveIdleTimeout(); got != tunnelIdle {
		t.Fatalf("default effectiveIdleTimeout() = %v, want %v", got, tunnelIdle)
	}
	ps.SetIdleTimeout(60 * time.Second)
	if got := ps.effectiveIdleTimeout(); got != 60*time.Second {
		t.Fatalf("configured effectiveIdleTimeout() = %v, want %v", got, 60*time.Second)
	}
}

func TestGitHubReaderPoolSizing(t *testing.T) {
	t.Run("iOSBufferSize16KiB", func(t *testing.T) {
		ps := &ProxyServer{
			Config: &config.Config{
				Server: config.ServerConfig{BufferSize: 16384},
			},
		}
		br := ps.getGitHubReader(strings.NewReader("hello"))
		if br.Size() != 16384 {
			t.Fatalf("reader size = %d, want 16384", br.Size())
		}
		ps.putGitHubReader(br)
	})

	t.Run("DesktopCappedAt32KiB", func(t *testing.T) {
		ps := &ProxyServer{
			Config: &config.Config{
				Server: config.ServerConfig{BufferSize: 65536},
			},
		}
		br := ps.getGitHubReader(strings.NewReader("hello"))
		if br.Size() != githubReaderBufSize {
			t.Fatalf("reader size = %d, want %d", br.Size(), githubReaderBufSize)
		}
		ps.putGitHubReader(br)
	})
}

func TestGitHubWriterPoolSizing(t *testing.T) {
	t.Run("SmallBufferSize8KiB", func(t *testing.T) {
		ps := &ProxyServer{
			Config: &config.Config{
				Server: config.ServerConfig{BufferSize: 8192},
			},
		}
		bw := ps.getGitHubWriter(io.Discard)
		if bw.Size() != 8192 {
			t.Fatalf("writer size = %d, want 8192", bw.Size())
		}
		ps.putGitHubWriter(bw)
	})

	t.Run("iOSBufferSize16KiB", func(t *testing.T) {
		ps := &ProxyServer{
			Config: &config.Config{
				Server: config.ServerConfig{BufferSize: 16384},
			},
		}
		bw := ps.getGitHubWriter(io.Discard)
		if bw.Size() != 16384 {
			t.Fatalf("writer size = %d, want 16384", bw.Size())
		}
		ps.putGitHubWriter(bw)
	})

	t.Run("DesktopCappedAt16KiB", func(t *testing.T) {
		ps := &ProxyServer{
			Config: &config.Config{
				Server: config.ServerConfig{BufferSize: 65536},
			},
		}
		bw := ps.getGitHubWriter(io.Discard)
		if bw.Size() != githubWriterBufSize {
			t.Fatalf("writer size = %d, want %d", bw.Size(), githubWriterBufSize)
		}
		ps.putGitHubWriter(bw)
	})
}

func TestServeGitHubH1_IdleTimeoutClosesBothConns(t *testing.T) {
	ps := &ProxyServer{
		Config: &config.Config{
			Server: config.ServerConfig{BufferSize: 16384},
		},
	}
	ps.SetIdleTimeout(80 * time.Millisecond)

	clientPeer, proxyClient := net.Pipe()
	proxyRemote, remotePeer := net.Pipe()
	defer clientPeer.Close()
	defer remotePeer.Close()

	done := make(chan struct{})
	start := time.Now()
	go func() {
		ps.serveGitHubH1(proxyClient, proxyRemote, "github.com", "127.0.0.1:1234", context.Background())
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("serveGitHubH1 did not exit after idle timeout")
	}
	if elapsed := time.Since(start); elapsed < 50*time.Millisecond {
		t.Fatalf("serveGitHubH1 exited too early: %v", elapsed)
	}

	// Both client and remote sides must be closed.
	one := make([]byte, 1)
	_ = clientPeer.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
	if _, err := clientPeer.Read(one); err == nil || isTimeout(err) {
		t.Fatalf("expected clientPeer to be closed, got err=%v", err)
	}
	_ = remotePeer.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
	if _, err := remotePeer.Read(one); err == nil || isTimeout(err) {
		t.Fatalf("expected remotePeer to be closed, got err=%v", err)
	}
}

func TestServeGitHubH1_StalledUpstreamTimeoutAndCancel(t *testing.T) {
	reqBytes := []byte("GET /owner/repo HTTP/1.1\r\nHost: github.com\r\n\r\n")

	t.Run("IdleTimeout", func(t *testing.T) {
		ps := &ProxyServer{}
		ps.SetIdleTimeout(80 * time.Millisecond)

		clientPeer, proxyClient := net.Pipe()
		proxyRemote, remotePeer := net.Pipe()
		defer clientPeer.Close()
		defer remotePeer.Close()

		done := make(chan struct{})
		go func() {
			ps.serveGitHubH1(proxyClient, proxyRemote, "github.com", "127.0.0.1:1234", context.Background())
			close(done)
		}()

		// Remote reads request then stalls indefinitely without responding.
		reqRead := make(chan struct{})
		go func() {
			defer close(reqRead)
			buf := make([]byte, 256)
			_, _ = remotePeer.Read(buf)
		}()

		if _, err := clientPeer.Write(reqBytes); err != nil {
			t.Fatalf("write request: %v", err)
		}
		<-reqRead

		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatal("stalled githubRoundTrip did not time out after idle timeout")
		}
	})

	t.Run("ContextCancel", func(t *testing.T) {
		ps := &ProxyServer{}
		ps.SetIdleTimeout(30 * time.Second)

		clientPeer, proxyClient := net.Pipe()
		proxyRemote, remotePeer := net.Pipe()
		defer clientPeer.Close()
		defer remotePeer.Close()

		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() {
			ps.serveGitHubH1(proxyClient, proxyRemote, "github.com", "127.0.0.1:1234", ctx)
			close(done)
		}()

		reqRead := make(chan struct{})
		go func() {
			defer close(reqRead)
			buf := make([]byte, 256)
			_, _ = remotePeer.Read(buf)
		}()

		if _, err := clientPeer.Write(reqBytes); err != nil {
			t.Fatalf("write request: %v", err)
		}
		<-reqRead

		cancel()
		select {
		case <-done:
		case <-time.After(500 * time.Millisecond):
			t.Fatal("stalled githubRoundTrip did not unblock promptly on context cancellation")
		}
	})
}

func TestFetchIntern_StalledTimeoutAndCancel(t *testing.T) {
	release := make(chan struct{})
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/stalled-headers":
			<-release
		case "/stalled-body":
			w.Header().Set("Content-Type", "application/octet-stream")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("chunk1"))
			if f, ok := w.(http.Flusher); ok {
				f.Flush()
			}
			<-release
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(func() {
		close(release)
		ts.Close()
	})
	tsURL, err := url.Parse(ts.URL)
	if err != nil {
		t.Fatalf("parse ts URL: %v", err)
	}

	makePS := func(idle time.Duration) *ProxyServer {
		ps := NewProxyServer(&config.Config{
			CheckHostname: "off",
			Timeout:       config.TimeoutConfig{Dial: 5},
			Server:        config.ServerConfig{BufferSize: 16384},
		}, rules.NewRules(), nil, &mockResolver{
			resolveFunc: func(ctx context.Context, host string, clientIP net.IP) (string, error) {
				return "127.0.0.1", nil
			},
		})
		ps.SetIdleTimeout(idle)
		ps.internPort = tsURL.Port()
		return ps
	}

	t.Run("IdleTimeout", func(t *testing.T) {
		ps := makePS(80 * time.Millisecond)
		start := time.Now()
		resp, err := ps.fetchIntern(context.Background(), "127.0.0.1:1234", http.MethodGet, "codeload.github.com", "codeload.github.com", "/stalled-headers", nil, true, 0)
		if err == nil {
			_ = resp.Body.Close()
			t.Fatal("expected timeout error from stalled fetchIntern, got nil")
		}
		if !isTimeout(err) {
			t.Fatalf("expected timeout error, got: %v", err)
		}
		if elapsed := time.Since(start); elapsed > 2*time.Second {
			t.Fatalf("fetchIntern took too long to time out: %v", elapsed)
		}
	})

	t.Run("ContextCancelDuringHeaders", func(t *testing.T) {
		ps := makePS(30 * time.Second)
		ctx, cancel := context.WithCancel(context.Background())
		go func() {
			time.Sleep(40 * time.Millisecond)
			cancel()
		}()
		start := time.Now()
		resp, err := ps.fetchIntern(ctx, "127.0.0.1:1234", http.MethodGet, "codeload.github.com", "codeload.github.com", "/stalled-headers", nil, true, 0)
		if err == nil {
			_ = resp.Body.Close()
			t.Fatal("expected error on context cancellation, got nil")
		}
		if elapsed := time.Since(start); elapsed > time.Second {
			t.Fatalf("fetchIntern did not unblock promptly on cancel: %v", elapsed)
		}
	})

	t.Run("ContextCancelDuringBodyRead", func(t *testing.T) {
		ps := makePS(30 * time.Second)
		ctx, cancel := context.WithCancel(context.Background())
		resp, err := ps.fetchIntern(ctx, "127.0.0.1:1234", http.MethodGet, "codeload.github.com", "codeload.github.com", "/stalled-body", nil, true, 0)
		if err != nil {
			t.Fatalf("fetchIntern /stalled-body: %v", err)
		}

		// Read initial chunk first.
		first := make([]byte, 6)
		if _, err := io.ReadFull(resp.Body, first); err != nil {
			_ = resp.Body.Close()
			t.Fatalf("read first chunk: %v", err)
		}
		if string(first) != "chunk1" {
			_ = resp.Body.Close()
			t.Fatalf("got %q, want chunk1", first)
		}

		readErr := make(chan error, 1)
		go func() {
			buf := make([]byte, 16)
			_, err := resp.Body.Read(buf)
			readErr <- err
		}()

		time.Sleep(30 * time.Millisecond)
		cancel()

		select {
		case err := <-readErr:
			if err == nil {
				t.Fatal("expected error after canceling context during body read")
			}
		case <-time.After(time.Second):
			t.Fatal("stalled connBody.Read did not unblock on context cancellation")
		}

		// Double Close must be safe and not double-put pooled reader.
		_ = resp.Body.Close()
		_ = resp.Body.Close()
	})
}

func TestServeGitHubH1_StreamingActivePastIdle(t *testing.T) {
	ps := &ProxyServer{
		Config: &config.Config{
			Server: config.ServerConfig{BufferSize: 16384},
		},
	}
	const idle = 120 * time.Millisecond
	ps.SetIdleTimeout(idle)

	clientPeer, proxyClient := net.Pipe()
	proxyRemote, remotePeer := net.Pipe()
	defer clientPeer.Close()
	defer remotePeer.Close()

	done := make(chan struct{})
	go func() {
		ps.serveGitHubH1(proxyClient, proxyRemote, "github.com", "127.0.0.1:1234", context.Background())
		close(done)
	}()

	const (
		numChunks = 10
		chunkSize = 4096
	)
	chunk := bytes.Repeat([]byte("Z"), chunkSize)

	// Remote reads request, then streams chunked response over ~300ms (> 2.5x idle).
	remoteErr := make(chan error, 1)
	go func() {
		br := bufio.NewReader(remotePeer)
		req, err := http.ReadRequest(br)
		if err != nil {
			remoteErr <- err
			return
		}
		_ = req.Body.Close()

		if _, err := io.WriteString(remotePeer, "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n"); err != nil {
			remoteErr <- err
			return
		}
		chunkHeader := fmt.Sprintf("%x\r\n", chunkSize)
		for i := 0; i < numChunks; i++ {
			if _, err := io.WriteString(remotePeer, chunkHeader); err != nil {
				remoteErr <- err
				return
			}
			if _, err := remotePeer.Write(chunk); err != nil {
				remoteErr <- err
				return
			}
			if _, err := io.WriteString(remotePeer, "\r\n"); err != nil {
				remoteErr <- err
				return
			}
			time.Sleep(30 * time.Millisecond)
		}
		_, err = io.WriteString(remotePeer, "0\r\n\r\n")
		remoteErr <- err
	}()

	req, _ := http.NewRequest(http.MethodGet, "http://github.com/owner/repo/stream", nil)
	req.Host = "github.com"
	req.Close = true
	if err := req.Write(clientPeer); err != nil {
		t.Fatalf("write request: %v", err)
	}

	resp, err := http.ReadResponse(bufio.NewReader(clientPeer), req)
	if err != nil {
		t.Fatalf("read streaming response: %v", err)
	}
	body, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil {
		t.Fatalf("read streaming body: %v", err)
	}
	if err := <-remoteErr; err != nil {
		t.Fatalf("remote stream error: %v", err)
	}
	if len(body) != numChunks*chunkSize {
		t.Fatalf("received %d bytes, want %d", len(body), numChunks*chunkSize)
	}

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("serveGitHubH1 did not exit after Connection: close")
	}
}

func TestServeGitHubH1_InternableRequestAndRedirect(t *testing.T) {
	const wantBody = "archive-payload-bytes"

	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Host == "codeload.github.com" && r.URL.Path == "/owner/repo/tar.gz/refs/tags/v1.0":
			if gotUA := r.Header.Get("User-Agent"); gotUA != "snirect-test" {
				http.Error(w, "missing User-Agent", http.StatusBadRequest)
				return
			}
			w.Header().Set("Location", "https://objects.githubusercontent.com/blob/archive.tar.gz?sig=abc")
			w.WriteHeader(http.StatusFound)
		case r.Host == "objects.githubusercontent.com" && r.URL.RequestURI() == "/blob/archive.tar.gz?sig=abc":
			w.Header().Set("Content-Type", "application/gzip")
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, wantBody)
		default:
			http.Error(w, fmt.Sprintf("unexpected host=%q uri=%q", r.Host, r.URL.RequestURI()), http.StatusNotFound)
		}
	}))
	defer ts.Close()
	tsURL, err := url.Parse(ts.URL)
	if err != nil {
		t.Fatalf("parse ts URL: %v", err)
	}

	rls := rules.NewRules()
	rls.AlterHostname["codeload.github.com"] = ""

	ps := NewProxyServer(&config.Config{
		CheckHostname: "off",
		Timeout:       config.TimeoutConfig{Dial: 5},
		Server:        config.ServerConfig{BufferSize: 16384},
	}, rls, nil, &mockResolver{
		resolveFunc: func(ctx context.Context, host string, clientIP net.IP) (string, error) {
			return "127.0.0.1", nil
		},
	})
	ps.SetIdleTimeout(5 * time.Second)
	ps.internPort = tsURL.Port()

	t.Run("InternableRequest", func(t *testing.T) {
		clientPeer, proxyClient := net.Pipe()
		proxyRemote, remotePeer := net.Pipe()
		defer clientPeer.Close()
		defer remotePeer.Close()

		done := make(chan struct{})
		go func() {
			ps.serveGitHubH1(proxyClient, proxyRemote, "github.com", "127.0.0.1:1234", context.Background())
			close(done)
		}()

		req, _ := http.NewRequest(http.MethodGet, "http://github.com/owner/repo/tar.gz/refs/tags/v1.0", nil)
		req.Host = "github.com"
		req.Header.Set("User-Agent", "snirect-test")
		req.Close = true
		if err := req.Write(clientPeer); err != nil {
			t.Fatalf("write request: %v", err)
		}

		resp, err := http.ReadResponse(bufio.NewReader(clientPeer), req)
		if err != nil {
			t.Fatalf("read response: %v", err)
		}
		body, err := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if err != nil {
			t.Fatalf("read body: %v", err)
		}
		if resp.StatusCode != http.StatusOK || string(body) != wantBody {
			t.Fatalf("got status=%d body=%q, want 200 %q", resp.StatusCode, string(body), wantBody)
		}
		<-done
	})

	t.Run("InternableRedirect", func(t *testing.T) {
		clientPeer, proxyClient := net.Pipe()
		proxyRemote, remotePeer := net.Pipe()
		defer clientPeer.Close()
		defer remotePeer.Close()

		done := make(chan struct{})
		go func() {
			ps.serveGitHubH1(proxyClient, proxyRemote, "github.com", "127.0.0.1:1234", context.Background())
			close(done)
		}()

		go func() {
			br := bufio.NewReader(remotePeer)
			req, err := http.ReadRequest(br)
			if err != nil {
				return
			}
			_ = req.Body.Close()
			_, _ = io.WriteString(remotePeer, "HTTP/1.1 302 Found\r\nLocation: https://codeload.github.com/owner/repo/tar.gz/refs/tags/v1.0\r\nContent-Length: 0\r\n\r\n")
		}()

		req, _ := http.NewRequest(http.MethodGet, "http://github.com/owner/repo/archive/v1.0/repo-v1.0.tar.gz", nil)
		req.Host = "github.com"
		req.Header.Set("User-Agent", "snirect-test")
		req.Close = true
		if err := req.Write(clientPeer); err != nil {
			t.Fatalf("write request: %v", err)
		}

		resp, err := http.ReadResponse(bufio.NewReader(clientPeer), req)
		if err != nil {
			t.Fatalf("read response: %v", err)
		}
		body, err := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if err != nil {
			t.Fatalf("read body: %v", err)
		}
		if resp.StatusCode != http.StatusOK || string(body) != wantBody {
			t.Fatalf("got status=%d body=%q, want 200 %q", resp.StatusCode, string(body), wantBody)
		}
		<-done
	})
}

func TestIsSameOriginOrSubdomain(t *testing.T) {
	allowed := [][2]string{
		{"github.com", "github.com"},
		{"github.com", "codeload.github.com"},
		{"www.github.com", "codeload.github.com"},
		{"codeload.github.com", "github.com"},
		{"codeload.github.com", "codeload.github.com"},
		{"GITHUB.COM.", "CODELOAD.github.com."},
		{"GitHub.com:443", "codeload.github.com:443"},
	}
	for _, tc := range allowed {
		if !isSameOriginOrSubdomain(tc[0], tc[1]) {
			t.Errorf("isSameOriginOrSubdomain(%q, %q) = false, want true", tc[0], tc[1])
		}
	}

	denied := [][2]string{
		{"github.com", "objects.githubusercontent.com"},
		{"github.com", "raw.githubusercontent.com"},
		{"github.com", "githubusercontent.com"},
		{"codeload.github.com", "objects.githubusercontent.com"},
		{"github.com", "evilgithub.com"},
		{"github.com", "github.com.evil.com"},
		{"github.com", ".github.com"},
		{"objects.githubusercontent.com", "github.com"},
		{"objects.githubusercontent.com", "codeload.github.com"},
		{"example.com", "github.com"},
		{"", "github.com"},
		{"github.com", ""},
	}
	for _, tc := range denied {
		if isSameOriginOrSubdomain(tc[0], tc[1]) {
			t.Errorf("isSameOriginOrSubdomain(%q, %q) = true, want false", tc[0], tc[1])
		}
	}
}

func TestInternRequestHeader(t *testing.T) {
	src := http.Header{
		"User-Agent":          {"test-agent"},
		"Range":               {"bytes=0-99"},
		"Authorization":       {"Bearer secret-token"},
		"If-None-Match":       {`"etag1"`},
		"If-Modified-Since":   {"Wed, 21 Oct 2015 07:28:00 GMT"},
		"Accept":              {"application/octet-stream"},
		"Cookie":              {"session=abc"},
		"Proxy-Authorization": {"Basic Zm9vOmJhcg=="},
	}

	withAuth := internRequestHeader(src, true)
	if got := withAuth.Get("Authorization"); got != "Bearer secret-token" {
		t.Errorf("allowAuth=true: Authorization = %q, want %q", got, "Bearer secret-token")
	}
	for _, k := range []string{"User-Agent", "Range", "If-None-Match", "If-Modified-Since", "Accept"} {
		if withAuth.Get(k) != src.Get(k) {
			t.Errorf("allowAuth=true: %s = %q, want %q", k, withAuth.Get(k), src.Get(k))
		}
	}
	if withAuth.Get("Cookie") != "" || withAuth.Get("Proxy-Authorization") != "" {
		t.Errorf("unexpected sensitive header copied: %v", withAuth)
	}

	withoutAuth := internRequestHeader(src, false)
	if got := withoutAuth.Get("Authorization"); got != "" {
		t.Errorf("allowAuth=false: Authorization = %q, want empty", got)
	}
	for _, k := range []string{"User-Agent", "Range", "If-None-Match", "If-Modified-Since", "Accept"} {
		if withoutAuth.Get(k) != src.Get(k) {
			t.Errorf("allowAuth=false: %s = %q, want %q", k, withoutAuth.Get(k), src.Get(k))
		}
	}

	if h := internRequestHeader(nil, true); len(h) != 0 {
		t.Errorf("internRequestHeader(nil, true) = %v, want empty", h)
	}
}

type recordedInternReq struct {
	host string
	path string
	auth string
	ua   string
}

// serveOneH1 handles a single HTTP/1.1 request on a net.Pipe connection and
// writes the given status, headers, and body.
func serveOneH1(c net.Conn, handler func(*http.Request) (int, http.Header, string)) {
	defer c.Close()
	req, err := http.ReadRequest(bufio.NewReader(c))
	if err != nil {
		return
	}
	_ = req.Body.Close()
	status, hdr, body := handler(req)
	resp := &http.Response{
		StatusCode:    status,
		Status:        fmt.Sprintf("%d %s", status, http.StatusText(status)),
		Proto:         "HTTP/1.1",
		ProtoMajor:    1,
		ProtoMinor:    1,
		Header:        hdr,
		Body:          io.NopCloser(strings.NewReader(body)),
		ContentLength: int64(len(body)),
		Close:         true,
	}
	if resp.Header == nil {
		resp.Header = make(http.Header)
	}
	_ = resp.Write(c)
}

func TestGitHubRoundTrip_AuthorizationRedirectPolicy(t *testing.T) {
	const token = "Bearer DUMMY_TOKEN_TEST"

	cases := []struct {
		name       string
		originHost string
		reqPath    string
		// originHandler handles the initial connection to originHost (nil if internableRequest skips it).
		originHandler func(*http.Request) (int, http.Header, string)
		// hostHandlers maps interned host -> handler invoked on each dial.
		hostHandlers map[string]func(*http.Request) (int, http.Header, string)
		wantBody     string
		wantHops     []recordedInternReq
	}{
		{
			name:       "cross-origin github.com to objects.githubusercontent.com strips auth",
			originHost: "github.com",
			reqPath:    "/owner/repo/releases/download/v1.0/asset.bin",
			originHandler: func(r *http.Request) (int, http.Header, string) {
				return http.StatusFound, http.Header{
					"Location": {"https://objects.githubusercontent.com/blob/test-asset?sig=inert"},
				}, ""
			},
			hostHandlers: map[string]func(*http.Request) (int, http.Header, string){
				"objects.githubusercontent.com": func(r *http.Request) (int, http.Header, string) {
					return http.StatusOK, nil, "asset-bytes"
				},
			},
			wantBody: "asset-bytes",
			wantHops: []recordedInternReq{
				{host: "objects.githubusercontent.com", path: "/blob/test-asset?sig=inert", auth: "", ua: "snirect-test"},
			},
		},
		{
			name:       "multi-hop github.com to codeload.github.com to objects.githubusercontent.com",
			originHost: "github.com",
			reqPath:    "/owner/repo/archive/v1.0/repo.tar.gz",
			originHandler: func(r *http.Request) (int, http.Header, string) {
				return http.StatusFound, http.Header{
					"Location": {"https://codeload.github.com/owner/repo/tar.gz/refs/tags/v1.0"},
				}, ""
			},
			hostHandlers: map[string]func(*http.Request) (int, http.Header, string){
				"codeload.github.com": func(r *http.Request) (int, http.Header, string) {
					return http.StatusFound, http.Header{
						"Location": {"https://objects.githubusercontent.com/archive/v1.0.tar.gz?sig=ok"},
					}, ""
				},
				"objects.githubusercontent.com": func(r *http.Request) (int, http.Header, string) {
					return http.StatusOK, nil, "tarball-bytes"
				},
			},
			wantBody: "tarball-bytes",
			wantHops: []recordedInternReq{
				{host: "codeload.github.com", path: "/owner/repo/tar.gz/refs/tags/v1.0", auth: token, ua: "snirect-test"},
				{host: "objects.githubusercontent.com", path: "/archive/v1.0.tar.gz?sig=ok", auth: "", ua: "snirect-test"},
			},
		},
		{
			name:       "same-site github.com to codeload.github.com preserves auth",
			originHost: "github.com",
			reqPath:    "/owner/repo/archive/v1.0/repo.zip",
			originHandler: func(r *http.Request) (int, http.Header, string) {
				return http.StatusFound, http.Header{
					"Location": {"https://codeload.github.com/owner/repo/zip/refs/tags/v1.0"},
				}, ""
			},
			hostHandlers: map[string]func(*http.Request) (int, http.Header, string){
				"codeload.github.com": func(r *http.Request) (int, http.Header, string) {
					return http.StatusOK, nil, "zip-bytes"
				},
			},
			wantBody: "zip-bytes",
			wantHops: []recordedInternReq{
				{host: "codeload.github.com", path: "/owner/repo/zip/refs/tags/v1.0", auth: token, ua: "snirect-test"},
			},
		},
		{
			name:       "direct internableRequest github.com to codeload.github.com preserves auth",
			originHost: "GITHUB.COM.",
			reqPath:    "/owner/repo/tar.gz/refs/tags/v1.0",
			hostHandlers: map[string]func(*http.Request) (int, http.Header, string){
				"codeload.github.com": func(r *http.Request) (int, http.Header, string) {
					return http.StatusOK, nil, "direct-tar-bytes"
				},
			},
			wantBody: "direct-tar-bytes",
			wantHops: []recordedInternReq{
				{host: "codeload.github.com", path: "/owner/repo/tar.gz/refs/tags/v1.0", auth: token, ua: "snirect-test"},
			},
		},
		{
			name:       "bounce-back from objects.githubusercontent.com to codeload.github.com never re-adds auth",
			originHost: "github.com",
			reqPath:    "/owner/repo/releases/download/v1.0/bounce.bin",
			originHandler: func(r *http.Request) (int, http.Header, string) {
				return http.StatusFound, http.Header{
					"Location": {"https://objects.githubusercontent.com/bounce?sig=1"},
				}, ""
			},
			hostHandlers: map[string]func(*http.Request) (int, http.Header, string){
				"objects.githubusercontent.com": func(r *http.Request) (int, http.Header, string) {
					return http.StatusFound, http.Header{
						"Location": {"https://codeload.github.com/owner/repo/tar.gz/refs/tags/v1.0"},
					}, ""
				},
				"codeload.github.com": func(r *http.Request) (int, http.Header, string) {
					return http.StatusOK, nil, "bounced-bytes"
				},
			},
			wantBody: "bounced-bytes",
			wantHops: []recordedInternReq{
				{host: "objects.githubusercontent.com", path: "/bounce?sig=1", auth: "", ua: "snirect-test"},
				{host: "codeload.github.com", path: "/owner/repo/tar.gz/refs/tags/v1.0", auth: "", ua: "snirect-test"},
			},
		},
	}

	origDial := dialInternUpstream
	t.Cleanup(func() { dialInternUpstream = origDial })

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var mu sync.Mutex
			var gotHops []recordedInternReq

			dialInternUpstream = func(_ *ProxyServer, _ context.Context, host, _ string) (net.Conn, error) {
				handler, ok := tc.hostHandlers[host]
				if !ok {
					return nil, fmt.Errorf("unexpected intern dial to %q", host)
				}
				clientSide, serverSide := net.Pipe()
				go serveOneH1(serverSide, func(r *http.Request) (int, http.Header, string) {
					mu.Lock()
					gotHops = append(gotHops, recordedInternReq{
						host: host,
						path: r.URL.RequestURI(),
						auth: r.Header.Get("Authorization"),
						ua:   r.Header.Get("User-Agent"),
					})
					mu.Unlock()
					return handler(r)
				})
				return clientSide, nil
			}

			remoteClient, remoteServer := net.Pipe()
			defer remoteClient.Close()
			if tc.originHandler != nil {
				go serveOneH1(remoteServer, tc.originHandler)
			} else {
				defer remoteServer.Close()
			}

			req, err := http.NewRequest(http.MethodGet, "https://"+tc.originHost+tc.reqPath, nil)
			if err != nil {
				t.Fatalf("NewRequest: %v", err)
			}
			req.Header.Set("Authorization", token)
			req.Header.Set("User-Agent", "snirect-test")

			ps := &ProxyServer{}
			resp, err := ps.githubRoundTrip(context.Background(), req, remoteClient, bufio.NewReader(remoteClient), tc.originHost, "127.0.0.1:12345")
			if err != nil {
				t.Fatalf("githubRoundTrip: %v", err)
			}
			body, err := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if err != nil {
				t.Fatalf("read body: %v", err)
			}
			if string(body) != tc.wantBody {
				t.Errorf("body = %q, want %q", string(body), tc.wantBody)
			}

			mu.Lock()
			defer mu.Unlock()
			if len(gotHops) != len(tc.wantHops) {
				t.Fatalf("got %d intern hops (%+v), want %d (%+v)", len(gotHops), gotHops, len(tc.wantHops), tc.wantHops)
			}
			for i, want := range tc.wantHops {
				if gotHops[i] != want {
					t.Errorf("hop[%d] = %+v, want %+v", i, gotHops[i], want)
				}
			}
		})
	}
}

func TestServeGitHubH1_IdleClientCloses(t *testing.T) {
	ps := &ProxyServer{
		Config: &config.Config{},
	}
	ps.SwapRules(rules.NewRules())
	ps.SetIdleTimeout(80 * time.Millisecond)

	clientPeer, client := net.Pipe()
	remote, remotePeer := net.Pipe()
	defer clientPeer.Close()
	defer remotePeer.Close()

	done := make(chan struct{})
	go func() {
		ps.serveGitHubH1(client, remote, "github.com", "127.0.0.1:12345", context.Background())
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("serveGitHubH1 did not close idle client after idleTimeout")
	}

	buf := make([]byte, 1)
	if _, err := clientPeer.Read(buf); err == nil {
		t.Fatal("expected clientPeer to observe closed connection")
	}
	if _, err := remotePeer.Read(buf); err == nil {
		t.Fatal("expected remotePeer to observe closed connection")
	}
}

func TestServeGitHubH1_StalledUpstreamCloses(t *testing.T) {
	ps := &ProxyServer{
		Config: &config.Config{},
	}
	ps.SwapRules(rules.NewRules())
	ps.SetIdleTimeout(80 * time.Millisecond)

	clientPeer, client := net.Pipe()
	remote, remotePeer := net.Pipe()
	defer clientPeer.Close()
	defer remotePeer.Close()

	done := make(chan struct{})
	go func() {
		ps.serveGitHubH1(client, remote, "github.com", "127.0.0.1:12345", context.Background())
		close(done)
	}()

	// Upstream reads the request, then stalls without sending any response.
	upstreamGotReq := make(chan error, 1)
	go func() {
		_, err := http.ReadRequest(bufio.NewReader(remotePeer))
		upstreamGotReq <- err
	}()

	if _, err := io.WriteString(clientPeer, "GET /owner/repo HTTP/1.1\r\nHost: github.com\r\n\r\n"); err != nil {
		t.Fatalf("client write failed: %v", err)
	}
	if err := <-upstreamGotReq; err != nil {
		t.Fatalf("upstream failed to read request: %v", err)
	}

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("serveGitHubH1 did not close stalled upstream after idleTimeout")
	}
}

func TestServeGitHubH1_StreamingBodyLongerThanIdle(t *testing.T) {
	ps := &ProxyServer{
		Config: &config.Config{},
	}
	ps.SwapRules(rules.NewRules())
	ps.SetIdleTimeout(100 * time.Millisecond)

	clientPeer, client := net.Pipe()
	remote, remotePeer := net.Pipe()
	defer clientPeer.Close()
	defer remotePeer.Close()

	done := make(chan struct{})
	go func() {
		ps.serveGitHubH1(client, remote, "github.com", "127.0.0.1:12345", context.Background())
		close(done)
	}()

	// Upstream streams 5 chunks spaced 45ms apart (225ms total > 100ms idleTimeout).
	go func() {
		defer remotePeer.Close()
		req, err := http.ReadRequest(bufio.NewReader(remotePeer))
		if err != nil {
			return
		}
		_ = req.Body.Close()
		_, _ = io.WriteString(remotePeer, "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n")
		for i := 0; i < 5; i++ {
			time.Sleep(45 * time.Millisecond)
			_, _ = io.WriteString(remotePeer, "5\r\nchunk\r\n")
		}
		_, _ = io.WriteString(remotePeer, "0\r\n\r\n")
	}()

	if _, err := io.WriteString(clientPeer, "GET /owner/repo HTTP/1.1\r\nHost: github.com\r\nConnection: close\r\n\r\n"); err != nil {
		t.Fatalf("client write failed: %v", err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(clientPeer), nil)
	if err != nil {
		t.Fatalf("client ReadResponse failed: %v", err)
	}
	body, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil {
		t.Fatalf("client ReadAll failed: %v", err)
	}
	want := strings.Repeat("chunk", 5)
	if string(body) != want {
		t.Fatalf("streamed body = %q, want %q", string(body), want)
	}

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("serveGitHubH1 did not exit after Connection: close response")
	}
}

type writeCountingConn struct {
	net.Conn
	writes atomic.Int32
}

func (c *writeCountingConn) Write(p []byte) (int, error) {
	c.writes.Add(1)
	return c.Conn.Write(p)
}

func TestServeGitHubH1_CoalescedWrites(t *testing.T) {
	var reqBuilder strings.Builder
	reqBuilder.WriteString("GET /owner/repo HTTP/1.1\r\nHost: github.com\r\nConnection: close\r\n")
	for i := 0; i < 30; i++ {
		fmt.Fprintf(&reqBuilder, "X-Req-Header-%02d: req-value-%02d\r\n", i, i)
	}
	reqBuilder.WriteString("\r\n")
	rawReq := reqBuilder.String()

	buildRawResp := func(chunked bool) string {
		var b strings.Builder
		b.WriteString("HTTP/1.1 200 OK\r\nConnection: close\r\n")
		if chunked {
			b.WriteString("Transfer-Encoding: chunked\r\n")
		} else {
			b.WriteString("Content-Length: 11\r\n")
		}
		for i := 0; i < 30; i++ {
			fmt.Fprintf(&b, "X-Resp-Header-%02d: resp-value-%02d\r\n", i, i)
		}
		b.WriteString("\r\n")
		if chunked {
			b.WriteString("b\r\nhello world\r\n0\r\n\r\n")
		} else {
			b.WriteString("hello world")
		}
		return b.String()
	}

	cases := []struct {
		name    string
		chunked bool
	}{
		{name: "FixedLength30Headers", chunked: false},
		{name: "ChunkedOneChunk30Headers", chunked: true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ps := &ProxyServer{
				Config: &config.Config{
					Server: config.ServerConfig{BufferSize: 16384},
				},
			}
			ps.SwapRules(rules.NewRules())

			clientPeer, rawClient := net.Pipe()
			rawRemote, remotePeer := net.Pipe()
			defer clientPeer.Close()
			defer remotePeer.Close()

			countedClient := &writeCountingConn{Conn: rawClient}
			countedRemote := &writeCountingConn{Conn: rawRemote}

			done := make(chan struct{})
			go func() {
				ps.serveGitHubH1(countedClient, countedRemote, "github.com", "127.0.0.1:12345", context.Background())
				close(done)
			}()

			rawResp := buildRawResp(tc.chunked)
			upstreamErr := make(chan error, 1)
			go func() {
				defer remotePeer.Close()
				req, err := http.ReadRequest(bufio.NewReader(remotePeer))
				if err != nil {
					upstreamErr <- err
					return
				}
				_ = req.Body.Close()
				for i := 0; i < 30; i++ {
					key := fmt.Sprintf("X-Req-Header-%02d", i)
					want := fmt.Sprintf("req-value-%02d", i)
					if got := req.Header.Get(key); got != want {
						upstreamErr <- fmt.Errorf("upstream header %s = %q, want %q", key, got, want)
						return
					}
				}
				_, err = io.WriteString(remotePeer, rawResp)
				upstreamErr <- err
			}()

			if _, err := io.WriteString(clientPeer, rawReq); err != nil {
				t.Fatalf("client write failed: %v", err)
			}
			resp, err := http.ReadResponse(bufio.NewReader(clientPeer), nil)
			if err != nil {
				t.Fatalf("client ReadResponse failed: %v", err)
			}
			body, err := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if err != nil {
				t.Fatalf("client ReadAll failed: %v", err)
			}
			if string(body) != "hello world" {
				t.Fatalf("body = %q, want %q", string(body), "hello world")
			}
			for i := 0; i < 30; i++ {
				key := fmt.Sprintf("X-Resp-Header-%02d", i)
				want := fmt.Sprintf("resp-value-%02d", i)
				if got := resp.Header.Get(key); got != want {
					t.Fatalf("client header %s = %q, want %q", key, got, want)
				}
			}

			if err := <-upstreamErr; err != nil {
				t.Fatalf("upstream error: %v", err)
			}

			select {
			case <-done:
			case <-time.After(2 * time.Second):
				t.Fatal("serveGitHubH1 did not exit")
			}

			if got := countedRemote.writes.Load(); got < 1 || got > 2 {
				t.Fatalf("remote underlying Write count = %d, want 1..2", got)
			}
			if got := countedClient.writes.Load(); got < 1 || got > 2 {
				t.Fatalf("client underlying Write count = %d, want 1..2", got)
			}
		})
	}

	t.Run("FetchInternCoalescedRequest", func(t *testing.T) {
		origDial := dialInternUpstream
		t.Cleanup(func() { dialInternUpstream = origDial })

		var countedIntern *writeCountingConn
		dialInternUpstream = func(_ *ProxyServer, _ context.Context, _, _ string) (net.Conn, error) {
			clientSide, serverSide := net.Pipe()
			countedIntern = &writeCountingConn{Conn: clientSide}
			go serveOneH1(serverSide, func(r *http.Request) (int, http.Header, string) {
				return http.StatusOK, nil, "archive-data"
			})
			return countedIntern, nil
		}

		ps := &ProxyServer{
			Config: &config.Config{
				Server: config.ServerConfig{BufferSize: 16384},
			},
		}
		t.Cleanup(func() { _ = ps.Shutdown(context.Background()) })
		hdr := http.Header{
			"User-Agent":        {"snirect-test"},
			"Range":             {"bytes=0-11"},
			"If-None-Match":     {`"etag-1"`},
			"If-Modified-Since": {"Wed, 21 Oct 2015 07:28:00 GMT"},
			"Accept":            {"application/octet-stream"},
			"Authorization":     {"Bearer token"},
		}
		resp, err := ps.fetchIntern(context.Background(), "127.0.0.1:12345", http.MethodGet, "github.com", "codeload.github.com", "/owner/repo/tar.gz/refs/tags/v1.0", hdr, true, 0)
		if err != nil {
			t.Fatalf("fetchIntern failed: %v", err)
		}
		body, err := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if err != nil {
			t.Fatalf("read intern body: %v", err)
		}
		if string(body) != "archive-data" {
			t.Fatalf("body = %q, want %q", string(body), "archive-data")
		}
		if got := countedIntern.writes.Load(); got < 1 || got > 2 {
			t.Fatalf("fetchIntern underlying Write count = %d, want 1..2", got)
		}
	})
}

func TestInternTransportConfig(t *testing.T) {
	ps := &ProxyServer{}
	ps.SetIdleTimeout(45 * time.Second)

	// Lifecycle hooks must not eagerly initialize the transport when unused.
	ps.OnLightSleep()
	if ps.internTransport.Load() != nil {
		t.Fatal("expected internTransport to remain nil before first fetchIntern")
	}

	tr := ps.getInternTransport()
	if tr == nil {
		t.Fatal("getInternTransport() returned nil")
	}
	if !tr.DisableCompression {
		t.Error("DisableCompression = false, want true")
	}
	if tr.ForceAttemptHTTP2 {
		t.Error("ForceAttemptHTTP2 = true, want false")
	}
	if tr.MaxIdleConns != internMaxIdleConns {
		t.Errorf("MaxIdleConns = %d, want %d", tr.MaxIdleConns, internMaxIdleConns)
	}
	if tr.MaxIdleConnsPerHost != internMaxIdleConnsPerHost {
		t.Errorf("MaxIdleConnsPerHost = %d, want %d", tr.MaxIdleConnsPerHost, internMaxIdleConnsPerHost)
	}
	if tr.IdleConnTimeout != 45*time.Second {
		t.Errorf("IdleConnTimeout = %v, want 45s", tr.IdleConnTimeout)
	}
	if _, err := tr.DialContext(context.Background(), "tcp", "codeload.github.com:80"); err == nil {
		t.Error("expected plaintext DialContext to fail closed")
	}
}

func TestFetchIntern_ReusesConnectionForSameHost(t *testing.T) {
	const rawCompressed = "\x1f\x8b\x08\x00raw-gzip-payload"
	var gotClientAddrs []string
	var addrMu sync.Mutex

	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ProtoMajor != 1 || r.ProtoMinor != 1 {
			http.Error(w, "expected HTTP/1.1", http.StatusHTTPVersionNotSupported)
			return
		}
		if r.Header.Get("Accept-Encoding") != "" {
			http.Error(w, "unexpected Accept-Encoding", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Encoding", "gzip")
		w.Header().Set("Content-Length", fmt.Sprintf("%d", len(rawCompressed)))
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, rawCompressed)
	}))
	defer ts.Close()

	tsURL, err := url.Parse(ts.URL)
	if err != nil {
		t.Fatalf("parse ts URL: %v", err)
	}

	ps := NewProxyServer(&config.Config{
		CheckHostname: "off",
		Timeout:       config.TimeoutConfig{Dial: 5},
		Server:        config.ServerConfig{BufferSize: 16384},
	}, rules.NewRules(), nil, &mockResolver{
		resolveFunc: func(ctx context.Context, host string, clientIP net.IP) (string, error) {
			return "127.0.0.1", nil
		},
	})
	ps.SetIdleTimeout(30 * time.Second)
	ps.internPort = tsURL.Port()
	t.Cleanup(func() { _ = ps.Shutdown(context.Background()) })

	origDial := dialInternUpstream
	t.Cleanup(func() { dialInternUpstream = origDial })

	var dials atomic.Int32
	dialInternUpstream = func(s *ProxyServer, ctx context.Context, host, clientAddr string) (net.Conn, error) {
		dials.Add(1)
		addrMu.Lock()
		gotClientAddrs = append(gotClientAddrs, clientAddr)
		addrMu.Unlock()
		return origDial(s, ctx, host, clientAddr)
	}

	for i := 0; i < 3; i++ {
		resp, err := ps.fetchIntern(context.Background(), "192.0.2.10:54321", http.MethodGet, "codeload.github.com", "codeload.github.com", fmt.Sprintf("/owner/repo/tar.gz/v%d", i), http.Header{"User-Agent": {"snirect-test"}}, true, 0)
		if err != nil {
			t.Fatalf("fetchIntern[%d]: %v", i, err)
		}
		if got := resp.Header.Get("Content-Encoding"); got != "gzip" {
			_ = resp.Body.Close()
			t.Fatalf("fetchIntern[%d] Content-Encoding = %q, want gzip", i, got)
		}
		if resp.ContentLength != int64(len(rawCompressed)) {
			_ = resp.Body.Close()
			t.Fatalf("fetchIntern[%d] ContentLength = %d, want %d", i, resp.ContentLength, len(rawCompressed))
		}
		body, err := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if err != nil {
			t.Fatalf("read body[%d]: %v", i, err)
		}
		if string(body) != rawCompressed {
			t.Fatalf("body[%d] = %q, want %q", i, string(body), rawCompressed)
		}
	}

	if got := dials.Load(); got != 1 {
		t.Fatalf("dialInternUpstream called %d times across 3 same-host fetches, want 1", got)
	}
	addrMu.Lock()
	defer addrMu.Unlock()
	if len(gotClientAddrs) != 1 || gotClientAddrs[0] != "192.0.2.10:54321" {
		t.Fatalf("recorded clientAddrs = %v, want [192.0.2.10:54321]", gotClientAddrs)
	}
}

func TestFetchIntern_SameHostRedirectReusesConnection(t *testing.T) {
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Host == "codeload.github.com" && r.URL.Path == "/hop1":
			w.Header().Set("Location", "https://codeload.github.com/hop2")
			w.WriteHeader(http.StatusFound)
			_, _ = io.WriteString(w, "redirecting to hop2")
		case r.Host == "codeload.github.com" && r.URL.Path == "/hop2":
			w.Header().Set("Location", "https://objects.githubusercontent.com/hop3")
			w.WriteHeader(http.StatusFound)
			_, _ = io.WriteString(w, "redirecting to hop3")
		case r.Host == "objects.githubusercontent.com" && r.URL.Path == "/hop3":
			w.Header().Set("Location", "https://codeload.github.com/final")
			w.WriteHeader(http.StatusFound)
		case r.Host == "codeload.github.com" && r.URL.Path == "/final":
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, "final-payload")
		default:
			http.Error(w, fmt.Sprintf("unexpected %s %s", r.Host, r.URL.Path), http.StatusNotFound)
		}
	}))
	defer ts.Close()

	tsURL, err := url.Parse(ts.URL)
	if err != nil {
		t.Fatalf("parse ts URL: %v", err)
	}

	ps := NewProxyServer(&config.Config{
		CheckHostname: "off",
		Timeout:       config.TimeoutConfig{Dial: 5},
		Server:        config.ServerConfig{BufferSize: 16384},
	}, rules.NewRules(), nil, &mockResolver{
		resolveFunc: func(ctx context.Context, host string, clientIP net.IP) (string, error) {
			return "127.0.0.1", nil
		},
	})
	ps.SetIdleTimeout(30 * time.Second)
	ps.internPort = tsURL.Port()
	t.Cleanup(func() { _ = ps.Shutdown(context.Background()) })

	origDial := dialInternUpstream
	t.Cleanup(func() { dialInternUpstream = origDial })

	var mu sync.Mutex
	hostDials := make(map[string]int)
	dialInternUpstream = func(s *ProxyServer, ctx context.Context, host, clientAddr string) (net.Conn, error) {
		mu.Lock()
		hostDials[host]++
		mu.Unlock()
		return origDial(s, ctx, host, clientAddr)
	}

	resp, err := ps.fetchIntern(context.Background(), "127.0.0.1:1234", http.MethodGet, "github.com", "codeload.github.com", "/hop1", nil, true, 0)
	if err != nil {
		t.Fatalf("fetchIntern redirect chain: %v", err)
	}
	body, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil {
		t.Fatalf("read final body: %v", err)
	}
	if string(body) != "final-payload" {
		t.Fatalf("body = %q, want final-payload", string(body))
	}

	mu.Lock()
	defer mu.Unlock()
	if hostDials["codeload.github.com"] != 1 {
		t.Errorf("codeload.github.com dials = %d, want 1", hostDials["codeload.github.com"])
	}
	if hostDials["objects.githubusercontent.com"] != 1 {
		t.Errorf("objects.githubusercontent.com dials = %d, want 1", hostDials["objects.githubusercontent.com"])
	}
}

func TestFetchIntern_ConnectionCloseAndPartialRead(t *testing.T) {
	t.Run("ConnectionClose", func(t *testing.T) {
		origDial := dialInternUpstream
		t.Cleanup(func() { dialInternUpstream = origDial })

		var dials atomic.Int32
		firstClosed := make(chan struct{})
		dialInternUpstream = func(_ *ProxyServer, _ context.Context, _, _ string) (net.Conn, error) {
			n := dials.Add(1)
			clientSide, serverSide := net.Pipe()
			go func() {
				defer serverSide.Close()
				br := bufio.NewReader(serverSide)
				req, err := http.ReadRequest(br)
				if err != nil {
					return
				}
				_ = req.Body.Close()
				if n == 1 {
					_, _ = io.WriteString(serverSide, "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nfirst")
					return
				}
				_, _ = io.WriteString(serverSide, "HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nsecond")
				_, _ = io.Copy(io.Discard, br)
			}()
			if n == 1 {
				return &closeNotifyConn{Conn: clientSide, closed: firstClosed}, nil
			}
			return clientSide, nil
		}

		ps := &ProxyServer{}
		t.Cleanup(func() { _ = ps.Shutdown(context.Background()) })

		resp1, err := ps.fetchIntern(context.Background(), "127.0.0.1:1234", http.MethodGet, "codeload.github.com", "codeload.github.com", "/one", nil, true, 0)
		if err != nil {
			t.Fatalf("first fetchIntern: %v", err)
		}
		b1, err := io.ReadAll(resp1.Body)
		_ = resp1.Body.Close()
		if err != nil || string(b1) != "first" {
			t.Fatalf("first body = (%q, %v), want (first, nil)", string(b1), err)
		}
		select {
		case <-firstClosed:
		case <-time.After(time.Second):
			t.Fatal("first connection was not closed after Connection: close response")
		}

		resp2, err := ps.fetchIntern(context.Background(), "127.0.0.1:1234", http.MethodGet, "codeload.github.com", "codeload.github.com", "/two", nil, true, 0)
		if err != nil {
			t.Fatalf("second fetchIntern: %v", err)
		}
		b2, err := io.ReadAll(resp2.Body)
		_ = resp2.Body.Close()
		if err != nil || string(b2) != "second" {
			t.Fatalf("second body = (%q, %v), want (second, nil)", string(b2), err)
		}
		if got := dials.Load(); got != 2 {
			t.Fatalf("dials = %d, want 2", got)
		}
	})

	t.Run("AbortedPartialBodyRead", func(t *testing.T) {
		origDial := dialInternUpstream
		t.Cleanup(func() { dialInternUpstream = origDial })

		var dials atomic.Int32
		firstClosed := make(chan struct{})
		dialInternUpstream = func(_ *ProxyServer, _ context.Context, _, _ string) (net.Conn, error) {
			n := dials.Add(1)
			clientSide, serverSide := net.Pipe()
			go func() {
				defer serverSide.Close()
				br := bufio.NewReader(serverSide)
				req, err := http.ReadRequest(br)
				if err != nil {
					return
				}
				_ = req.Body.Close()
				if n == 1 {
					_, _ = io.WriteString(serverSide, "HTTP/1.1 200 OK\r\nContent-Length: 1024\r\n\r\npartial")
					_, _ = io.Copy(io.Discard, br)
					return
				}
				_, _ = io.WriteString(serverSide, "HTTP/1.1 200 OK\r\nContent-Length: 12\r\n\r\nclean-second")
				_, _ = io.Copy(io.Discard, br)
			}()
			if n == 1 {
				return &closeNotifyConn{Conn: clientSide, closed: firstClosed}, nil
			}
			return clientSide, nil
		}

		ps := &ProxyServer{}
		t.Cleanup(func() { _ = ps.Shutdown(context.Background()) })

		resp1, err := ps.fetchIntern(context.Background(), "127.0.0.1:1234", http.MethodGet, "codeload.github.com", "codeload.github.com", "/partial", nil, true, 0)
		if err != nil {
			t.Fatalf("first fetchIntern: %v", err)
		}
		part := make([]byte, 7)
		if _, err := io.ReadFull(resp1.Body, part); err != nil || string(part) != "partial" {
			_ = resp1.Body.Close()
			t.Fatalf("partial read = (%q, %v), want (partial, nil)", string(part), err)
		}
		_ = resp1.Body.Close()

		select {
		case <-firstClosed:
		case <-time.After(time.Second):
			t.Fatal("first connection was not closed after aborted partial body read")
		}

		resp2, err := ps.fetchIntern(context.Background(), "127.0.0.1:1234", http.MethodGet, "codeload.github.com", "codeload.github.com", "/clean", nil, true, 0)
		if err != nil {
			t.Fatalf("second fetchIntern: %v", err)
		}
		b2, err := io.ReadAll(resp2.Body)
		_ = resp2.Body.Close()
		if err != nil || string(b2) != "clean-second" {
			t.Fatalf("second body = (%q, %v), want (clean-second, nil)", string(b2), err)
		}
		if got := dials.Load(); got != 2 {
			t.Fatalf("dials = %d, want 2", got)
		}
	})
}

func TestFetchIntern_LifecycleHooksCloseIdleConnections(t *testing.T) {
	hooks := []struct {
		name           string
		invoke         func(*ProxyServer)
		verifyRedialed bool
	}{
		{"OnLightSleep", func(ps *ProxyServer) { ps.OnLightSleep() }, true},
		{"OnSleep", func(ps *ProxyServer) { ps.OnSleep() }, true},
		{"OnWake", func(ps *ProxyServer) { ps.OnWake() }, true},
		{"OnNetworkChange", func(ps *ProxyServer) { ps.OnNetworkChange() }, true},
		{"OnReload", func(ps *ProxyServer) { ps.OnReload() }, true},
		{"Shutdown", func(ps *ProxyServer) { _ = ps.Shutdown(context.Background()) }, false},
	}

	origDial := dialInternUpstream
	t.Cleanup(func() { dialInternUpstream = origDial })

	for _, h := range hooks {
		t.Run(h.name, func(t *testing.T) {
			var dials atomic.Int32
			firstClosed := make(chan struct{})
			dialInternUpstream = func(_ *ProxyServer, _ context.Context, _, _ string) (net.Conn, error) {
				n := dials.Add(1)
				clientSide, serverSide := net.Pipe()
				go func() {
					defer serverSide.Close()
					br := bufio.NewReader(serverSide)
					for {
						req, err := http.ReadRequest(br)
						if err != nil {
							return
						}
						_ = req.Body.Close()
						_, err = io.WriteString(serverSide, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
						if err != nil {
							return
						}
					}
				}()
				if n == 1 {
					return &closeNotifyConn{Conn: clientSide, closed: firstClosed}, nil
				}
				return clientSide, nil
			}

			ps := &ProxyServer{}
			t.Cleanup(func() { _ = ps.Shutdown(context.Background()) })

			resp, err := ps.fetchIntern(context.Background(), "127.0.0.1:1234", http.MethodGet, "codeload.github.com", "codeload.github.com", "/idle", nil, true, 0)
			if err != nil {
				t.Fatalf("first fetchIntern: %v", err)
			}
			body, err := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if err != nil || string(body) != "ok" {
				t.Fatalf("first body = (%q, %v), want (ok, nil)", string(body), err)
			}

			// Verify connection stays open while idle before the hook runs.
			select {
			case <-firstClosed:
				t.Fatal("pooled connection closed prematurely before lifecycle hook")
			default:
			}

			h.invoke(ps)

			select {
			case <-firstClosed:
			case <-time.After(time.Second):
				t.Fatalf("idle pooled connection was not closed promptly by %s", h.name)
			}

			if h.verifyRedialed {
				resp2, err := ps.fetchIntern(context.Background(), "127.0.0.1:1234", http.MethodGet, "codeload.github.com", "codeload.github.com", "/after", nil, true, 0)
				if err != nil {
					t.Fatalf("post-%s fetchIntern: %v", h.name, err)
				}
				body2, err := io.ReadAll(resp2.Body)
				_ = resp2.Body.Close()
				if err != nil || string(body2) != "ok" {
					t.Fatalf("post-%s body = (%q, %v), want (ok, nil)", h.name, string(body2), err)
				}
				if got := dials.Load(); got != 2 {
					t.Fatalf("dials after %s = %d, want 2", h.name, got)
				}
			}
		})
	}
}

func BenchmarkFetchIntern_RepeatedHost(b *testing.B) {
	payload := bytes.Repeat([]byte("a"), 1024)
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/octet-stream")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(payload)
	}))
	defer ts.Close()

	tsURL, err := url.Parse(ts.URL)
	if err != nil {
		b.Fatalf("parse ts URL: %v", err)
	}

	ps := NewProxyServer(&config.Config{
		CheckHostname: "off",
		Timeout:       config.TimeoutConfig{Dial: 5},
		Server:        config.ServerConfig{BufferSize: 16384},
	}, rules.NewRules(), nil, &mockResolver{
		resolveFunc: func(ctx context.Context, host string, clientIP net.IP) (string, error) {
			return "127.0.0.1", nil
		},
	})
	ps.SetIdleTimeout(30 * time.Second)
	ps.internPort = tsURL.Port()

	origDial := dialInternUpstream
	var dials atomic.Int64
	dialInternUpstream = func(s *ProxyServer, ctx context.Context, host, clientAddr string) (net.Conn, error) {
		dials.Add(1)
		return origDial(s, ctx, host, clientAddr)
	}
	defer func() { dialInternUpstream = origDial }()

	hdr := http.Header{"User-Agent": {"snirect-bench"}}
	ctx := context.Background()

	// Warm up once before timing.
	resp, err := ps.fetchIntern(ctx, "127.0.0.1:1234", http.MethodGet, "codeload.github.com", "codeload.github.com", "/owner/repo/tar.gz/refs/tags/v1.0", hdr, true, 0)
	if err != nil {
		b.Fatalf("warmup fetchIntern: %v", err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()

	dials.Store(0)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		resp, err := ps.fetchIntern(ctx, "127.0.0.1:1234", http.MethodGet, "codeload.github.com", "codeload.github.com", "/owner/repo/tar.gz/refs/tags/v1.0", hdr, true, 0)
		if err != nil {
			b.Fatalf("fetchIntern: %v", err)
		}
		_, err = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		if err != nil {
			b.Fatalf("read body: %v", err)
		}
	}
	b.StopTimer()
	b.ReportMetric(float64(dials.Load())/float64(b.N), "dials/op")
	_ = ps.Shutdown(context.Background())
}
