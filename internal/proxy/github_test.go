package proxy

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/http"
	"strings"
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

func TestServeGitHubH1_IdleClientCloses(t *testing.T) {
	ps := &ProxyServer{
		Config: &config.Config{},
		Rules:  rules.NewRules(),
	}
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
		Rules:  rules.NewRules(),
	}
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
		Rules:  rules.NewRules(),
	}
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
