package proxy

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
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
