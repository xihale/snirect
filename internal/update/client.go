package update

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"time"

	"github.com/xihale/snirect/internal/keepalive"
	"github.com/xihale/snirect/internal/proxy"
	"github.com/xihale/snirect/internal/rules"
)

// Client talks to GitHub Releases using the same Hosts-IP + empty-SNI path
// the proxy uses, so a check works even when the proxy itself is not up.
type Client struct {
	Rules   *rules.Rules
	APIBase string
	HTTP    *http.Client
	// Do, if set, replaces HTTP.Do. Tests inject this to avoid the network.
	Do func(*http.Request) (*http.Response, error)
	// Progress, when set, receives asset-download progress and retry notices.
	// nil keeps the download silent.
	Progress io.Writer
}

const defaultAPIBase = "https://api.github.com"

// New returns a Client that dials GitHub via built-in Hosts/SNI rules.
func New() *Client {
	r, err := rules.LoadRules()
	if err != nil || r == nil {
		r = rules.NewRules()
	}
	return &Client{
		Rules:   r,
		APIBase: defaultAPIBase,
		HTTP: &http.Client{
			Timeout:       0, // callers bound the whole op with context
			Transport:     newTransport(r, nil, true),
			CheckRedirect: checkHTTPSRedirect,
		},
	}
}

func newTransport(r *rules.Rules, dialer *net.Dialer, keepAlives bool) *http.Transport {
	tr := &http.Transport{
		Proxy:             nil, // never inherit HTTP_PROXY (loop / chicken-egg)
		ForceAttemptHTTP2: false,
		DisableKeepAlives: !keepAlives,
		DialContext:       rejectPlaintextDial,
		DialTLSContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return dialTLS(ctx, r, dialer, addr)
		},
	}
	if keepAlives {
		tr.MaxIdleConns = 4
		tr.MaxIdleConnsPerHost = 2
		tr.IdleConnTimeout = 30 * time.Second
	}
	return tr
}

func dialTLS(ctx context.Context, r *rules.Rules, dialer *net.Dialer, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	ip := host
	if mapped, ok := r.GetHost(host); ok && mapped != "" {
		ip = mapped
	}
	d := dialer
	if d == nil {
		d = keepalive.NewNoKeepAliveDialer(30 * time.Second)
	}
	raw, err := d.DialContext(ctx, "tcp", net.JoinHostPort(ip, port))
	if err != nil {
		return nil, err
	}
	sni := host
	if alt, ok := r.GetAlterHostname(host); ok {
		sni = alt
	}
	tc := tls.Client(raw, &tls.Config{
		ServerName:         sni,
		InsecureSkipVerify: true,
		NextProtos:         []string{"http/1.1"},
	})
	if err := tc.HandshakeContext(ctx); err != nil {
		raw.Close()
		return nil, err
	}
	policy, ok := r.GetCertVerify(host)
	if !ok {
		policy, _ = rules.ParseCertPolicy(true)
	}
	if !proxy.VerifyCert(tc, host, sni, policy, r.GetIgnoreExpiry(host)) {
		tc.Close()
		return nil, fmt.Errorf("certificate rejected for %s", host)
	}
	return tc, nil
}

// CloseIdleConnections closes any idle connections held by the underlying HTTP
// transport. It is a safe no-op when the client, HTTP client, or transport is
// nil or does not support closing idle connections.
func (c *Client) CloseIdleConnections() {
	if c == nil || c.HTTP == nil {
		return
	}
	if t, ok := c.HTTP.Transport.(interface{ CloseIdleConnections() }); ok {
		t.CloseIdleConnections()
	}
}

func (c *Client) roundTrip(req *http.Request) (*http.Response, error) {
	if c.Do != nil {
		return c.Do(req)
	}
	if c.HTTP == nil {
		return nil, fmt.Errorf("update client has no HTTP transport")
	}
	return c.HTTP.Do(req)
}

func (c *Client) get(ctx context.Context, rawURL, userAgent string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	if err := requireHTTPSURL(req.URL); err != nil {
		return nil, err
	}
	if userAgent == "" {
		userAgent = "snirect"
	}
	req.Header.Set("User-Agent", userAgent)
	req.Header.Set("Accept", "application/vnd.github+json")
	// Pin the REST API shape; asset hosts ignore it.
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	return c.roundTrip(req)
}
