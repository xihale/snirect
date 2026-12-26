package update

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/xihale/snirect/internal/keepalive"
	"github.com/xihale/snirect/internal/proxy"
	"github.com/xihale/snirect/internal/rules"
)

// DefaultRuleURLs lists the primary GitHub Cealing-Host source followed by
// mirror fallbacks (matching Sheas-Cealer-Droid).
var DefaultRuleURLs = []string{
	"https://raw.githubusercontent.com/SpaceTimee/Cealing-Host/main/Cealing-Host.json",
	"https://gitlab.com/SpaceTimee/Cealing-Host/-/raw/main/Cealing-Host.json",
	"https://cdn.jsdelivr.net/gh/SpaceTimee/Cealing-Host@main/Cealing-Host.json",
}

// MaxRulesPayloadBytes caps downloaded rule payloads so mobile environments
// (notably iOS's 24 MiB soft memory cap) cannot be OOM-killed by an oversized
// or hostile upstream response.
const MaxRulesPayloadBytes = 4 << 20 // 4 MiB

// RuleSyncResult describes the outcome of fetching and optionally saving
// upstream Cealing-Host rules.
type RuleSyncResult struct {
	SourceURL     string
	SHA256        string
	HostsCount    int
	AlterCount    int
	Changed       bool
	CachePath     string
	PayloadLength int
}

// RuleSyncClient fetches and validates upstream Cealing-Host JSON rules using
// the same Hosts-IP + empty-SNI transport as binary updates, never inheriting
// HTTP_PROXY.
type RuleSyncClient struct {
	Rules    *rules.Rules
	HTTP     *http.Client
	Do       func(*http.Request) (*http.Response, error)
	MaxBytes int64
	// Progress, when set, receives plain-text status lines for each mirror
	// attempt and fallback error. nil keeps fetches silent.
	Progress io.Writer
}

// NewRuleSyncClient creates a RuleSyncClient backed by r (falling back to
// built-in rules if r is nil) and an optional outbound dialer (e.g. Android's
// protect() bypass dialer).
func NewRuleSyncClient(r *rules.Rules, dialer *net.Dialer) *RuleSyncClient {
	if r == nil {
		loaded, err := rules.LoadRules()
		if err != nil || loaded == nil {
			r = rules.NewRules()
		} else {
			r = loaded
		}
	}
	var transport *http.Transport
	if dialer == nil {
		transport = newTransport(r)
	} else {
		transport = newTransportWithDialer(r, dialer)
	}
	return &RuleSyncClient{
		Rules: r,
		HTTP: &http.Client{
			Timeout:       0, // callers bound operations with context
			Transport:     transport,
			CheckRedirect: checkHTTPSRedirect,
		},
		MaxBytes: MaxRulesPayloadBytes,
	}
}

func newTransportWithDialer(r *rules.Rules, dialer *net.Dialer) *http.Transport {
	return &http.Transport{
		Proxy:             nil, // never inherit HTTP_PROXY (loop / chicken-egg)
		ForceAttemptHTTP2: false,
		DisableKeepAlives: true,
		DialContext:       rejectPlaintextDial,
		DialTLSContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return dialTLSWithDialer(ctx, r, dialer, addr)
		},
	}
}

func dialTLSWithDialer(ctx context.Context, r *rules.Rules, dialer *net.Dialer, addr string) (net.Conn, error) {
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
func (c *RuleSyncClient) CloseIdleConnections() {
	if c == nil || c.HTTP == nil {
		return
	}
	if t, ok := c.HTTP.Transport.(interface{ CloseIdleConnections() }); ok {
		t.CloseIdleConnections()
	}
}

func (c *RuleSyncClient) maxBytes() int64 {
	if c != nil && c.MaxBytes > 0 {
		return c.MaxBytes
	}
	return MaxRulesPayloadBytes
}

func (c *RuleSyncClient) roundTrip(req *http.Request) (*http.Response, error) {
	if c.Do != nil {
		return c.Do(req)
	}
	if c.HTTP == nil {
		return nil, fmt.Errorf("rule sync client has no HTTP transport")
	}
	return c.HTTP.Do(req)
}

// Fetch tries each URL in order until one returns a valid Cealing-Host JSON payload.
// It returns the raw validated JSON bytes, the parsed overlay, and the winning source URL.
func (c *RuleSyncClient) Fetch(ctx context.Context, urls []string) ([]byte, *rules.Overlay, string, error) {
	candidates := sanitizeURLs(urls)
	if len(candidates) == 0 {
		candidates = DefaultRuleURLs
	}

	var errs []string
	for i, rawURL := range candidates {
		if c.Progress != nil {
			fmt.Fprintf(c.Progress, "trying %s (%d/%d)...\n", rawURL, i+1, len(candidates))
		}
		payload, ov, err := c.fetchOne(ctx, rawURL)
		if err == nil {
			return payload, ov, rawURL, nil
		}
		if c.Progress != nil {
			fmt.Fprintf(c.Progress, "failed %s: %v\n", rawURL, err)
		}
		errs = append(errs, fmt.Sprintf("%s: %v", rawURL, err))
		if ctx.Err() != nil {
			break
		}
	}
	return nil, nil, "", fmt.Errorf("all rule sources failed (%s)", strings.Join(errs, "; "))
}

func (c *RuleSyncClient) fetchOne(ctx context.Context, rawURL string) ([]byte, *rules.Overlay, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, nil, err
	}
	if err := requireHTTPSURL(req.URL); err != nil {
		return nil, nil, err
	}
	req.Header.Set("User-Agent", "snirect")
	req.Header.Set("Accept", "application/json")

	resp, err := c.roundTrip(req)
	if err != nil {
		return nil, nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}

	limit := c.maxBytes()
	data, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, nil, fmt.Errorf("read response: %w", err)
	}
	if int64(len(data)) > limit {
		return nil, nil, fmt.Errorf("payload exceeds maximum allowed size (%d bytes)", limit)
	}

	ov, err := rules.ParseCealingHostJSON(data)
	if err != nil {
		return nil, nil, fmt.Errorf("validation failed: %w", err)
	}
	return data, ov, nil
}

// SyncToFile fetches and validates upstream Cealing-Host rules from urls.
// Unless checkOnly is true, it writes the validated JSON atomically to cachePath.
// Existing cache files are never modified on fetch or validation failure.
func (c *RuleSyncClient) SyncToFile(ctx context.Context, urls []string, cachePath string, checkOnly bool) (RuleSyncResult, error) {
	payload, ov, srcURL, err := c.Fetch(ctx, urls)
	if err != nil {
		return RuleSyncResult{}, err
	}

	sum := sha256.Sum256(payload)
	hexSum := hex.EncodeToString(sum[:])

	changed := true
	if cachePath != "" {
		if existing, err := os.ReadFile(cachePath); err == nil {
			if bytes.Equal(bytes.TrimSpace(existing), bytes.TrimSpace(payload)) {
				changed = false
			}
		}
	}

	res := RuleSyncResult{
		SourceURL:     srcURL,
		SHA256:        hexSum,
		HostsCount:    len(ov.Hosts),
		AlterCount:    len(ov.AlterHostname),
		Changed:       changed,
		CachePath:     cachePath,
		PayloadLength: len(payload),
	}

	if checkOnly || cachePath == "" || !changed {
		return res, nil
	}

	if err := writeFileAtomic(cachePath, payload, 0o600); err != nil {
		return RuleSyncResult{}, fmt.Errorf("write rules cache %s: %w", cachePath, err)
	}
	return res, nil
}

func sanitizeURLs(urls []string) []string {
	var out []string
	for _, u := range urls {
		if trimmed := strings.TrimSpace(u); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

func writeFileAtomic(dst string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(dst)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".rules-cache-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, dst); err != nil {
		return err
	}
	cleanup = false
	return nil
}
