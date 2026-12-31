package proxy

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xihale/snirect/internal/logger"
)

// GitHub archive / "Download ZIP" URLs 302 to codeload.github.com. The
// dedicated codeload vhost (real SNI) currently 301s back to
// github.com/<owner>/<repo>/tar.gz/... which 404s. Empty SNI to the Hosts IP
// for codeload still serves the blob. Terminating HTTP on these hosts lets us
// follow the first hop internally and never show the client the broken 301.

func isGitHubHTTPHost(host string) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	switch host {
	case "github.com", "www.github.com", "codeload.github.com":
		return true
	}
	return false
}

func isCodeloadBlobPath(path string) bool {
	// /<owner>/<repo>/(tar.gz|zip|legacy.tar.gz|legacy.zip|tarball|zipball)/...
	path = strings.TrimPrefix(path, "/")
	i := strings.IndexByte(path, '/')
	if i <= 0 {
		return false
	}
	rest := path[i+1:]
	j := strings.IndexByte(rest, '/')
	if j <= 0 {
		return false
	}
	rest = rest[j+1:]
	if k := strings.IndexByte(rest, '/'); k >= 0 {
		rest = rest[:k]
	}
	switch rest {
	case "tar.gz", "zip", "legacy.tar.gz", "legacy.zip", "tarball", "zipball":
		return true
	}
	return false
}

// internableRedirect maps a GitHub blob redirect onto a host+path we can fetch
// with the SNI-stripped Hosts IP. Anything else (login, HTML pages) is left
// for the client to follow.
func internableRedirect(location string) (host, path string, ok bool) {
	if location == "" {
		return "", "", false
	}
	u, err := url.Parse(location)
	if err != nil || u.Host == "" {
		return "", "", false
	}
	h := strings.ToLower(u.Hostname())
	reqURI := u.RequestURI()
	switch {
	case h == "codeload.github.com":
		return "codeload.github.com", reqURI, true
	case (h == "github.com" || h == "www.github.com") && isCodeloadBlobPath(u.Path):
		return "codeload.github.com", reqURI, true
	case h == "githubusercontent.com" || strings.HasSuffix(h, ".githubusercontent.com"):
		return h, reqURI, true
	}
	return "", "", false
}

// githubHook adapts the GitHub archive/codeload workaround below to the
// tunnelHook registry: pin HTTP/1.1 upstream and serve the established
// tunnel through the H1 intercept loop so broken redirects can be
// intern-followed before the client ever sees them.
type githubHook struct{}

func (githubHook) match(host, sni string) bool {
	return isGitHubHTTPHost(host) || isGitHubHTTPHost(sni)
}
func (githubHook) domains() []string {
	return []string{"github.com", "www.github.com", "codeload.github.com"}
}
func (githubHook) pinALPN() []string  { return []string{"http/1.1"} }
func (githubHook) interceptsH1() bool { return true }

func (githubHook) serveH1(s *ProxyServer, client, remote net.Conn, host, clientAddr string, ctx context.Context) {
	s.serveGitHubH1(client, remote, host, clientAddr, ctx)
}

const (
	githubReaderBufSize = 32 * 1024
	githubWriterBufSize = 16 * 1024
)

// idleDeadlineConn wraps a net.Conn with activity-based read and write
// deadlines refreshed at most once per refreshInterval (matching
// tunnelWithIdle). Active streams refresh deadlines on progress so long
// transfers never hit a fixed total-connection cap, while idle or stalled
// peers time out after idle.
type idleDeadlineConn struct {
	net.Conn
	idle            time.Duration
	refreshInterval time.Duration
	lastActivity    atomic.Int64
	lastReadSet     atomic.Int64
	lastWriteSet    atomic.Int64
}

func newIdleDeadlineConn(c net.Conn, idle time.Duration) net.Conn {
	if idle <= 0 {
		return c
	}
	refreshInterval := 15 * time.Second
	if quarter := idle / 4; quarter < refreshInterval {
		refreshInterval = quarter
	}
	if refreshInterval <= 0 {
		refreshInterval = time.Millisecond
	}
	ic := &idleDeadlineConn{
		Conn:            c,
		idle:            idle,
		refreshInterval: refreshInterval,
	}
	ic.lastActivity.Store(time.Now().UnixNano())
	return ic
}

func (c *idleDeadlineConn) refreshReadDeadline() {
	now := time.Now()
	nowNano := now.UnixNano()
	last := c.lastReadSet.Load()
	if last == 0 || nowNano-last >= int64(c.refreshInterval) {
		_ = c.SetReadDeadline(now.Add(c.idle))
		c.lastReadSet.Store(nowNano)
	}
}

func (c *idleDeadlineConn) refreshWriteDeadline() {
	now := time.Now()
	nowNano := now.UnixNano()
	last := c.lastWriteSet.Load()
	if last == 0 || nowNano-last >= int64(c.refreshInterval) {
		_ = c.SetWriteDeadline(now.Add(c.idle))
		c.lastWriteSet.Store(nowNano)
	}
}

func (c *idleDeadlineConn) Read(p []byte) (int, error) {
	for {
		c.refreshReadDeadline()
		n, err := c.Conn.Read(p)
		if n > 0 {
			c.lastActivity.Store(time.Now().UnixNano())
			return n, err
		}
		if err != nil && isTimeout(err) {
			last := time.Unix(0, c.lastActivity.Load())
			if time.Since(last) < c.idle {
				now := time.Now()
				_ = c.SetReadDeadline(last.Add(c.idle))
				c.lastReadSet.Store(now.UnixNano())
				continue
			}
		}
		return n, err
	}
}

func (c *idleDeadlineConn) Write(p []byte) (int, error) {
	total := 0
	for {
		c.refreshWriteDeadline()
		n, err := c.Conn.Write(p[total:])
		if n > 0 {
			total += n
			c.lastActivity.Store(time.Now().UnixNano())
		}
		if err == nil || total == len(p) {
			return total, err
		}
		if isTimeout(err) {
			last := time.Unix(0, c.lastActivity.Load())
			if time.Since(last) < c.idle {
				now := time.Now()
				_ = c.SetWriteDeadline(last.Add(c.idle))
				c.lastWriteSet.Store(now.UnixNano())
				continue
			}
		}
		return total, err
	}
}

func (s *ProxyServer) githubReaderSize() int {
	return min(s.tunnelBufferSize(), githubReaderBufSize)
}

func (s *ProxyServer) getGitHubReader(r io.Reader) *bufio.Reader {
	s.githubReaderPoolOnce.Do(func() {
		sz := s.githubReaderSize()
		s.githubReaderPoolSize = sz
		s.githubReaderPool = sync.Pool{
			New: func() any {
				return bufio.NewReaderSize(nil, sz)
			},
		}
	})
	br := s.githubReaderPool.Get().(*bufio.Reader)
	br.Reset(r)
	return br
}

func (s *ProxyServer) putGitHubReader(br *bufio.Reader) {
	if br == nil {
		return
	}
	br.Reset(nil)
	if br.Size() == s.githubReaderPoolSize {
		s.githubReaderPool.Put(br)
	}
}

func (s *ProxyServer) githubWriterSize() int {
	return min(s.tunnelBufferSize(), githubWriterBufSize)
}

func (s *ProxyServer) getGitHubWriter(w io.Writer) *bufio.Writer {
	s.githubWriterPoolOnce.Do(func() {
		sz := s.githubWriterSize()
		s.githubWriterPoolSize = sz
		s.githubWriterPool = sync.Pool{
			New: func() any {
				return bufio.NewWriterSize(nil, sz)
			},
		}
	})
	bw := s.githubWriterPool.Get().(*bufio.Writer)
	bw.Reset(w)
	return bw
}

func (s *ProxyServer) putGitHubWriter(bw *bufio.Writer) {
	if bw == nil {
		return
	}
	bw.Reset(nil)
	if bw.Size() == s.githubWriterPoolSize {
		s.githubWriterPool.Put(bw)
	}
}

// flushBeforeBlockReader wraps a streaming response body so any buffered
// response bytes in bw are flushed right before a Read would block on the
// upstream network connection (i.e. when br has no buffered bytes left).
type flushBeforeBlockReader struct {
	io.ReadCloser
	br *bufio.Reader
	bw *bufio.Writer
}

func (r *flushBeforeBlockReader) Read(p []byte) (int, error) {
	if r.bw.Buffered() > 0 && r.br.Buffered() == 0 {
		if err := r.bw.Flush(); err != nil {
			return 0, err
		}
	}
	return r.ReadCloser.Read(p)
}

func (s *ProxyServer) serveGitHubH1(client, remote net.Conn, host, clientAddr string, ctx context.Context) {
	defer client.Close()
	defer remote.Close()

	if ctx == nil {
		ctx = context.Background()
	}
	if ctx.Err() != nil {
		return
	}
	if ctx.Done() != nil {
		stop := context.AfterFunc(ctx, func() {
			_ = client.Close()
			_ = remote.Close()
		})
		defer stop()
	}

	idle := s.effectiveIdleTimeout()
	idleClient := newIdleDeadlineConn(client, idle)
	idleRemote := newIdleDeadlineConn(remote, idle)

	cbr := s.getGitHubReader(idleClient)
	defer s.putGitHubReader(cbr)
	cbw := s.getGitHubWriter(idleClient)
	defer s.putGitHubWriter(cbw)
	rbr := s.getGitHubReader(idleRemote)
	defer s.putGitHubReader(rbr)
	rbw := s.getGitHubWriter(idleRemote)
	defer s.putGitHubWriter(rbw)

	for {
		_ = client.SetReadDeadline(time.Now().Add(idle))
		req, err := http.ReadRequest(cbr)
		if err != nil {
			return
		}
		resp, err := s.githubRoundTrip(ctx, req, rbw, rbr, host, clientAddr)
		_ = req.Body.Close()
		if err != nil {
			logger.Upstream().Debug("github intern round-trip failed", "host", host, "path", req.URL.Path, "error", err)
			return
		}
		if resp.ContentLength < 0 && resp.Body != http.NoBody {
			srcReader := rbr
			if cb, ok := resp.Body.(*connBody); ok && cb.br != nil {
				srcReader = cb.br
			}
			resp.Body = &flushBeforeBlockReader{
				ReadCloser: resp.Body,
				br:         srcReader,
				bw:         cbw,
			}
		}
		err = resp.Write(cbw)
		_ = resp.Body.Close()
		if err != nil {
			return
		}
		if err := cbw.Flush(); err != nil {
			return
		}
		if req.Close || resp.Close {
			return
		}
	}
}

func normalizeGitHubHost(host string) string {
	host = strings.TrimSpace(host)
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	return strings.ToLower(strings.TrimSuffix(host, "."))
}

// isSameOriginOrSubdomain reports whether Authorization may be forwarded from
// originHost to targetHost. Modeled on Go net/http redirect credential rules:
// credentials are only kept when the initial host is a GitHub HTTP host
// (github.com, www.github.com, codeload.github.com) and the target host is
// github.com or a subdomain of github.com (such as codeload.github.com).
func isSameOriginOrSubdomain(originHost, targetHost string) bool {
	origin := normalizeGitHubHost(originHost)
	target := normalizeGitHubHost(targetHost)
	if !isGitHubHTTPHost(origin) {
		return false
	}
	return target == "github.com" || (len(target) > len(".github.com") && strings.HasSuffix(target, ".github.com"))
}

func (s *ProxyServer) githubRoundTrip(ctx context.Context, req *http.Request, remote io.Writer, rbr *bufio.Reader, host, clientAddr string) (*http.Response, error) {
	if internHost, path, ok := internableRequest(host, req.URL.RequestURI()); ok {
		allowAuth := isSameOriginOrSubdomain(host, internHost)
		return s.fetchIntern(ctx, clientAddr, req.Method, host, internHost, path, req.Header, allowAuth, 0)
	}

	if err := req.Write(remote); err != nil {
		return nil, err
	}
	if flusher, ok := remote.(interface{ Flush() error }); ok {
		if err := flusher.Flush(); err != nil {
			return nil, err
		}
	}
	resp, err := http.ReadResponse(rbr, req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		if internHost, path, ok := internableRedirect(resp.Header.Get("Location")); ok {
			io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
			allowAuth := isSameOriginOrSubdomain(host, internHost)
			return s.fetchIntern(ctx, clientAddr, req.Method, host, internHost, path, req.Header, allowAuth, 0)
		}
	}
	return resp, nil
}

func internableRequest(host, reqURI string) (internHost, path string, ok bool) {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	u, err := url.Parse(reqURI)
	if err != nil {
		return "", "", false
	}
	// Only rewrite the broken 301 target (github.com/<owner>/<repo>/tar.gz/...).
	// Direct CONNECT to codeload already uses the Hosts IP + empty SNI; pass it
	// through and intern-follow only if that hop still 301s.
	if (host == "github.com" || host == "www.github.com") && isCodeloadBlobPath(u.Path) {
		return "codeload.github.com", reqURI, true
	}
	return "", "", false
}

const maxInternRedirects = 4

// dialInternUpstream dials an interned redirect target over TLS and verifies
// its certificate. Overridden in tests to route hostnames to in-memory servers
// without binding port 443.
var dialInternUpstream = func(s *ProxyServer, ctx context.Context, host, clientAddr string) (net.Conn, error) {
	port := s.internPort
	if port == "" {
		port = "443"
	}
	targetSNI := s.determineSNI(host, host)
	rc, err := s.connectToRemote(ctx, host, port, clientAddr, host, targetSNI, []string{"http/1.1"})
	if err != nil {
		return nil, err
	}
	if !s.verifyServerCert(rc, host, targetSNI) {
		_ = rc.Close()
		return nil, errUpstreamCert
	}
	return rc, nil
}

func (s *ProxyServer) fetchIntern(ctx context.Context, clientAddr, method, originHost, host, path string, hdr http.Header, allowAuth bool, depth int) (*http.Response, error) {
	if depth > maxInternRedirects {
		return nil, errTooManyInternRedirects
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	rc, err := dialInternUpstream(s, ctx, host, clientAddr)
	if err != nil {
		return nil, err
	}
	var stopCancel func() bool
	if ctx.Done() != nil {
		stopCancel = context.AfterFunc(ctx, func() {
			_ = rc.Close()
		})
	}
	stop := func() {
		if stopCancel != nil {
			stopCancel()
		}
	}

	allowAuth = allowAuth && isSameOriginOrSubdomain(originHost, host)
	reqHdr := internRequestHeader(hdr, allowAuth)

	idleRC := newIdleDeadlineConn(rc, s.effectiveIdleTimeout())

	u, err := url.ParseRequestURI(path)
	if err != nil {
		u = &url.URL{Path: path}
	}
	out := &http.Request{
		Method:     method,
		URL:        &url.URL{Scheme: "https", Host: host, Path: u.Path, RawQuery: u.RawQuery},
		Host:       host,
		Header:     reqHdr,
		Close:      true,
		Proto:      "HTTP/1.1",
		ProtoMajor: 1,
		ProtoMinor: 1,
	}

	bw := s.getGitHubWriter(idleRC)
	writeErr := out.Write(bw)
	if writeErr == nil {
		writeErr = bw.Flush()
	}
	s.putGitHubWriter(bw)
	if writeErr != nil {
		stop()
		_ = idleRC.Close()
		return nil, writeErr
	}
	br := s.getGitHubReader(idleRC)
	resp, err := http.ReadResponse(br, out)
	if err != nil {
		stop()
		_ = idleRC.Close()
		s.putGitHubReader(br)
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		_ = resp.Body.Close()
		stop()
		_ = idleRC.Close()
		s.putGitHubReader(br)
		return nil, err
	}
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		if internHost, next, ok := internableRedirect(resp.Header.Get("Location")); ok {
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			stop()
			_ = idleRC.Close()
			s.putGitHubReader(br)
			nextAllowAuth := allowAuth && isSameOriginOrSubdomain(originHost, internHost)
			return s.fetchIntern(ctx, clientAddr, method, originHost, internHost, next, reqHdr, nextAllowAuth, depth+1)
		}
	}
	// Body is tied to rc; the caller Close()s the body which closes the conn
	// via the response's underlying reader once drained. Pin rc and the pooled
	// reader to the body so a short-read still releases both the socket and
	// the reader without returning the reader while reads are still active.
	resp.Body = &connBody{
		ReadCloser: resp.Body,
		c:          idleRC,
		br:         br,
		putReader:  s.putGitHubReader,
		stopCancel: stopCancel,
	}
	logger.Upstream().Debug("github intern fetch", "host", host, "path", path, "status", resp.StatusCode)
	return resp, nil
}

func internRequestHeader(src http.Header, allowAuth bool) http.Header {
	h := make(http.Header)
	if src == nil {
		return h
	}
	for _, k := range []string{"User-Agent", "Range", "If-None-Match", "If-Modified-Since", "Accept"} {
		if v := src.Values(k); len(v) > 0 {
			h[k] = append([]string(nil), v...)
		}
	}
	if allowAuth {
		if v := src.Values("Authorization"); len(v) > 0 {
			h["Authorization"] = append([]string(nil), v...)
		}
	}
	return h
}

type connBody struct {
	io.ReadCloser
	c          net.Conn
	br         *bufio.Reader
	putReader  func(*bufio.Reader)
	stopCancel func() bool
	closeOnce  sync.Once
	closeErr   error
}

func (b *connBody) Close() error {
	b.closeOnce.Do(func() {
		if b.stopCancel != nil {
			b.stopCancel()
		}
		b.closeErr = b.ReadCloser.Close()
		_ = b.c.Close()
		if b.br != nil && b.putReader != nil {
			b.putReader(b.br)
			b.br = nil
		}
	})
	return b.closeErr
}

var (
	errUpstreamCert           = errors.New("upstream certificate rejected")
	errTooManyInternRedirects = errors.New("too many intern redirects")
)
