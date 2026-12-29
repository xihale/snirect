package update

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

func TestRuleSyncClient_NeverInheritsHTTPProxy(t *testing.T) {
	c := NewRuleSyncClient(nil, nil)
	tr, ok := c.HTTP.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("expected *http.Transport, got %T", c.HTTP.Transport)
	}
	if tr.Proxy != nil {
		t.Fatal("RuleSyncClient transport must set Proxy = nil to avoid proxy loops")
	}
}

func TestRuleSyncClient_MirrorFallbackAndAtomicWrite(t *testing.T) {
	validBody := `[[["$example.com", "*.example.com"], "sni.example", "1.2.3.4"]]`
	var tried []string

	c := NewRuleSyncClient(nil, nil)
	c.Do = func(req *http.Request) (*http.Response, error) {
		tried = append(tried, req.URL.String())
		switch req.URL.String() {
		case "https://primary.test/rules.json":
			return nil, errors.New("connection reset")
		case "https://mirror1.test/rules.json":
			return &http.Response{
				StatusCode: http.StatusBadGateway,
				Body:       io.NopCloser(strings.NewReader("bad gateway")),
			}, nil
		case "https://mirror2.test/rules.json":
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(strings.NewReader(validBody)),
			}, nil
		default:
			t.Fatalf("unexpected URL %s", req.URL.String())
			return nil, nil
		}
	}

	cachePath := filepath.Join(t.TempDir(), "rules_upstream.json")
	urls := []string{
		"https://primary.test/rules.json",
		"https://mirror1.test/rules.json",
		"https://mirror2.test/rules.json",
	}

	res, err := c.SyncToFile(context.Background(), urls, cachePath, false)
	if err != nil {
		t.Fatalf("SyncToFile() error = %v", err)
	}
	if len(tried) != 3 {
		t.Fatalf("tried %d URLs, want 3: %v", len(tried), tried)
	}
	if res.SourceURL != "https://mirror2.test/rules.json" {
		t.Errorf("SourceURL = %q, want mirror2", res.SourceURL)
	}
	if !res.Changed || res.HostsCount != 2 || res.AlterCount != 2 {
		t.Errorf("unexpected result: %+v", res)
	}

	gotBytes, err := os.ReadFile(cachePath)
	if err != nil {
		t.Fatalf("read cache file: %v", err)
	}
	if string(gotBytes) != validBody {
		t.Errorf("cache content = %q, want %q", string(gotBytes), validBody)
	}

	// Second check with identical payload reports Changed=false.
	res2, err := c.SyncToFile(context.Background(), []string{"https://mirror2.test/rules.json"}, cachePath, true)
	if err != nil {
		t.Fatalf("second SyncToFile(--check) error = %v", err)
	}
	if res2.Changed {
		t.Error("expected Changed=false for identical payload")
	}
}

func TestRuleSyncClient_CorruptedPayloadPreservesCache(t *testing.T) {
	cachePath := filepath.Join(t.TempDir(), "rules_upstream.json")
	original := `[[["existing.example"], "", "5.6.7.8"]]`
	if err := os.WriteFile(cachePath, []byte(original), 0o600); err != nil {
		t.Fatal(err)
	}

	c := NewRuleSyncClient(nil, nil)
	c.Do = func(req *http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: http.StatusOK,
			Body:       io.NopCloser(strings.NewReader(`{not valid cealing-host}`)),
		}, nil
	}

	if _, err := c.SyncToFile(context.Background(), []string{"https://bad.test/rules.json"}, cachePath, false); err == nil {
		t.Fatal("expected validation error for corrupted payload")
	}

	after, err := os.ReadFile(cachePath)
	if err != nil {
		t.Fatal(err)
	}
	if string(after) != original {
		t.Fatalf("existing cache was modified on failure: got %q", string(after))
	}
}

func TestRuleSyncClient_EnforcesMaxPayloadSize(t *testing.T) {
	c := NewRuleSyncClient(nil, nil)
	c.MaxBytes = 32
	c.Do = func(req *http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: http.StatusOK,
			Body:       io.NopCloser(strings.NewReader(`[[["very-long-domain-name.example.com"], "sni.example.com", "1.2.3.4"]]`)),
		}, nil
	}

	if _, _, _, err := c.Fetch(context.Background(), []string{"https://big.test/rules.json"}); err == nil {
		t.Fatal("expected payload size limit error")
	}
}

func TestRuleSyncClient_EmitsProgressOnFallback(t *testing.T) {
	var progress bytes.Buffer
	c := NewRuleSyncClient(nil, nil)
	c.Progress = &progress
	c.Do = func(req *http.Request) (*http.Response, error) {
		if req.URL.String() == "https://primary.test/rules.json" {
			return nil, errors.New("dial timeout")
		}
		return &http.Response{
			StatusCode: http.StatusOK,
			Body:       io.NopCloser(strings.NewReader(`[[["ok.example"], "", "1.2.3.4"]]`)),
		}, nil
	}

	urls := []string{"https://primary.test/rules.json", "https://mirror.test/rules.json"}
	_, _, src, err := c.Fetch(context.Background(), urls)
	if err != nil {
		t.Fatalf("Fetch() error = %v", err)
	}
	if src != "https://mirror.test/rules.json" {
		t.Fatalf("src = %q, want mirror", src)
	}
	got := progress.String()
	for _, want := range []string{
		"trying https://primary.test/rules.json (1/2)...",
		"failed https://primary.test/rules.json: dial timeout",
		"trying https://mirror.test/rules.json (2/2)...",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("progress output missing %q:\n%s", want, got)
		}
	}
}

func TestTransportsDisableKeepAlives(t *testing.T) {
	tests := []struct {
		name              string
		tr                http.RoundTripper
		disableKeepAlives bool
	}{
		{"update_client", New().HTTP.Transport, false},
		{"rule_sync_default", NewRuleSyncClient(nil, nil).HTTP.Transport, true},
		{"rule_sync_custom_dialer", NewRuleSyncClient(nil, &net.Dialer{Timeout: 5 * time.Second}).HTTP.Transport, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			tr, ok := tc.tr.(*http.Transport)
			if !ok {
				t.Fatalf("expected *http.Transport, got %T", tc.tr)
			}
			if tr.DisableKeepAlives != tc.disableKeepAlives {
				t.Fatalf("DisableKeepAlives = %v, want %v", tr.DisableKeepAlives, tc.disableKeepAlives)
			}
			if !tc.disableKeepAlives {
				if tr.MaxIdleConnsPerHost <= 0 {
					t.Fatalf("MaxIdleConnsPerHost = %d, want > 0 when keep-alives are enabled", tr.MaxIdleConnsPerHost)
				}
				if tr.IdleConnTimeout <= 0 {
					t.Fatalf("IdleConnTimeout = %v, want > 0 when keep-alives are enabled", tr.IdleConnTimeout)
				}
			}
		})
	}
}

type roundTripperFunc func(*http.Request) (*http.Response, error)

func (f roundTripperFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

type spyIdleCloserTransport struct {
	closed int
}

func (s *spyIdleCloserTransport) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, errors.New("not implemented")
}

func (s *spyIdleCloserTransport) CloseIdleConnections() {
	s.closed++
}

func TestCloseIdleConnections(t *testing.T) {
	// Safe no-ops for nil receivers, nil HTTP client, nil Transport, and mock RoundTripper.
	var nilClient *Client
	nilClient.CloseIdleConnections()
	(&Client{}).CloseIdleConnections()
	(&Client{HTTP: &http.Client{}}).CloseIdleConnections()
	(&Client{HTTP: &http.Client{Transport: roundTripperFunc(nil)}}).CloseIdleConnections()

	var nilRuleClient *RuleSyncClient
	nilRuleClient.CloseIdleConnections()
	(&RuleSyncClient{}).CloseIdleConnections()
	(&RuleSyncClient{HTTP: &http.Client{}}).CloseIdleConnections()
	(&RuleSyncClient{HTTP: &http.Client{Transport: roundTripperFunc(nil)}}).CloseIdleConnections()

	clientSpy := &spyIdleCloserTransport{}
	(&Client{HTTP: &http.Client{Transport: clientSpy}}).CloseIdleConnections()
	if clientSpy.closed != 1 {
		t.Fatalf("Client.CloseIdleConnections() called transport %d times, want 1", clientSpy.closed)
	}

	ruleSpy := &spyIdleCloserTransport{}
	(&RuleSyncClient{HTTP: &http.Client{Transport: ruleSpy}}).CloseIdleConnections()
	if ruleSpy.closed != 1 {
		t.Fatalf("RuleSyncClient.CloseIdleConnections() called transport %d times, want 1", ruleSpy.closed)
	}
}

func TestRuleSyncClient_SyncToFileSkipsWriteWhenUnchanged(t *testing.T) {
	validBody := `[[["$example.com", "*.example.com"], "sni.example", "1.2.3.4"]]`
	cachePath := filepath.Join(t.TempDir(), "rules_upstream.json")
	if err := os.WriteFile(cachePath, []byte(validBody), 0o600); err != nil {
		t.Fatal(err)
	}
	past := time.Now().Add(-2 * time.Hour).Truncate(time.Second)
	if err := os.Chtimes(cachePath, past, past); err != nil {
		t.Fatal(err)
	}
	infoBefore, err := os.Stat(cachePath)
	if err != nil {
		t.Fatal(err)
	}

	c := NewRuleSyncClient(nil, nil)
	c.Do = func(req *http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: http.StatusOK,
			Body:       io.NopCloser(strings.NewReader("\n" + validBody + "\n")),
		}, nil
	}

	res, err := c.SyncToFile(context.Background(), []string{"https://mirror.test/rules.json"}, cachePath, false)
	if err != nil {
		t.Fatalf("SyncToFile() error = %v", err)
	}
	if res.Changed {
		t.Fatal("expected Changed=false for unchanged trimmed payload")
	}
	if res.CachePath != cachePath || res.SourceURL != "https://mirror.test/rules.json" {
		t.Fatalf("unexpected result metadata: %+v", res)
	}

	infoAfter, err := os.Stat(cachePath)
	if err != nil {
		t.Fatal(err)
	}
	if !os.SameFile(infoBefore, infoAfter) {
		t.Fatal("cache file was replaced despite Changed=false")
	}
	if !infoAfter.ModTime().Equal(infoBefore.ModTime()) {
		t.Fatalf("cache file mtime changed from %v to %v despite Changed=false", infoBefore.ModTime(), infoAfter.ModTime())
	}
	gotBytes, err := os.ReadFile(cachePath)
	if err != nil {
		t.Fatal(err)
	}
	if string(gotBytes) != validBody {
		t.Fatalf("cache file content mutated: got %q, want %q", string(gotBytes), validBody)
	}
}

func TestRuleSyncClient_CustomDialerUsedForTLS(t *testing.T) {
	const validBody = `[[["example.com"], "", "1.2.3.4"]]`

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(validBody))
	}))
	defer srv.Close()

	var dialCalls atomic.Int32
	customDialer := &net.Dialer{
		Timeout: 5 * time.Second,
		Control: func(network, address string, _ syscall.RawConn) error {
			dialCalls.Add(1)
			return nil
		},
	}

	c := NewRuleSyncClient(loopbackRules(), customDialer)
	tr, ok := c.HTTP.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("expected *http.Transport, got %T", c.HTTP.Transport)
	}
	if tr.Proxy != nil {
		t.Fatal("RuleSyncClient transport with custom dialer must set Proxy = nil")
	}
	if tr.ForceAttemptHTTP2 {
		t.Fatal("RuleSyncClient transport with custom dialer must set ForceAttemptHTTP2 = false")
	}
	if !tr.DisableKeepAlives {
		t.Fatal("RuleSyncClient transport with custom dialer must set DisableKeepAlives = true")
	}
	if tr.DialContext == nil {
		t.Fatal("RuleSyncClient transport with custom dialer must set DialContext to fail closed")
	}

	payload, ov, src, err := c.Fetch(context.Background(), []string{srv.URL + "/rules.json"})
	if err != nil {
		t.Fatalf("Fetch() with custom dialer error = %v", err)
	}
	if string(payload) != validBody {
		t.Fatalf("payload = %q, want %q", string(payload), validBody)
	}
	if len(ov.Hosts) != 1 || src != srv.URL+"/rules.json" {
		t.Fatalf("unexpected Fetch result: hosts=%d src=%q", len(ov.Hosts), src)
	}
	if got := dialCalls.Load(); got != 1 {
		t.Fatalf("custom dialer Control invoked %d times, want 1", got)
	}
}

func TestRuleSyncClient_TransportResponseHeaderTimeout(t *testing.T) {
	// Binary update client must keep ResponseHeaderTimeout unset so large/slow
	// release asset downloads are not tightened.
	updateTr, ok := New().HTTP.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("expected *http.Transport on update Client, got %T", New().HTTP.Transport)
	}
	if updateTr.ResponseHeaderTimeout != 0 {
		t.Fatalf("update Client ResponseHeaderTimeout = %v, want 0", updateTr.ResponseHeaderTimeout)
	}

	cases := []struct {
		name   string
		client *RuleSyncClient
	}{
		{"default_dialer", NewRuleSyncClient(nil, nil)},
		{"custom_dialer", NewRuleSyncClient(nil, &net.Dialer{Timeout: 5 * time.Second})},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tr, ok := tc.client.HTTP.Transport.(*http.Transport)
			if !ok {
				t.Fatalf("expected *http.Transport, got %T", tc.client.HTTP.Transport)
			}
			if tr.ResponseHeaderTimeout != DefaultMirrorTimeout {
				t.Fatalf("ResponseHeaderTimeout = %v, want %v", tr.ResponseHeaderTimeout, DefaultMirrorTimeout)
			}
			if tc.client.MirrorTimeout != DefaultMirrorTimeout {
				t.Fatalf("MirrorTimeout = %v, want %v", tc.client.MirrorTimeout, DefaultMirrorTimeout)
			}
			if tr.Proxy != nil {
				t.Fatal("expected Proxy = nil")
			}
			if tr.ForceAttemptHTTP2 {
				t.Fatal("expected ForceAttemptHTTP2 = false")
			}
			if !tr.DisableKeepAlives {
				t.Fatal("expected DisableKeepAlives = true")
			}
			if tr.DialContext == nil {
				t.Fatal("expected DialContext != nil (rejectPlaintextDial)")
			}
		})
	}
}

func TestRuleSyncClient_HungPrimaryFailsOverWithinMirrorTimeout(t *testing.T) {
	const validBody = `[[["ok.example"], "", "1.2.3.4"]]`

	var progress bytes.Buffer
	var tried []string
	c := NewRuleSyncClient(nil, nil)
	c.MirrorTimeout = 80 * time.Millisecond
	c.Progress = &progress
	c.Do = func(req *http.Request) (*http.Response, error) {
		tried = append(tried, req.URL.String())
		if req.URL.String() == "https://primary.test/rules.json" {
			<-req.Context().Done()
			return nil, req.Context().Err()
		}
		return &http.Response{
			StatusCode: http.StatusOK,
			Body:       io.NopCloser(strings.NewReader(validBody)),
		}, nil
	}

	parentCtx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	start := time.Now()
	_, _, src, err := c.Fetch(parentCtx, []string{
		"https://primary.test/rules.json",
		"https://mirror.test/rules.json",
	})
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("Fetch() error = %v", err)
	}
	if src != "https://mirror.test/rules.json" {
		t.Fatalf("src = %q, want mirror", src)
	}
	if len(tried) != 2 || tried[0] != "https://primary.test/rules.json" || tried[1] != "https://mirror.test/rules.json" {
		t.Fatalf("unexpected mirror order: %v", tried)
	}
	if elapsed > 2*time.Second {
		t.Fatalf("Fetch() took %v; expected failover within MirrorTimeout (%v) instead of 60s parent deadline", elapsed, c.MirrorTimeout)
	}

	got := progress.String()
	for _, want := range []string{
		"trying https://primary.test/rules.json (1/2)...",
		"failed https://primary.test/rules.json: context deadline exceeded",
		"trying https://mirror.test/rules.json (2/2)...",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("progress output missing %q:\n%s", want, got)
		}
	}
}

func TestRuleSyncClient_HungPrimaryTLSServerFailover(t *testing.T) {
	const validBody = `[[["tls.example"], "", "1.2.3.4"]]`

	hungUnblock := make(chan struct{})
	hungSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-hungUnblock:
		}
	}))
	defer func() {
		close(hungUnblock)
		hungSrv.Close()
	}()

	healthySrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(validBody))
	}))
	defer healthySrv.Close()

	c := NewRuleSyncClient(loopbackRules(), nil)
	c.MirrorTimeout = 100 * time.Millisecond

	parentCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	start := time.Now()
	payload, ov, src, err := c.Fetch(parentCtx, []string{
		hungSrv.URL + "/rules.json",
		healthySrv.URL + "/rules.json",
	})
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("Fetch() error = %v", err)
	}
	if string(payload) != validBody || len(ov.Hosts) != 1 || src != healthySrv.URL+"/rules.json" {
		t.Fatalf("unexpected Fetch result: src=%q hosts=%d", src, len(ov.Hosts))
	}
	if elapsed > 2*time.Second {
		t.Fatalf("TLS failover took %v; expected ~%v instead of 15s parent deadline", elapsed, c.MirrorTimeout)
	}
}

func TestRuleSyncClient_TwoStalledMirrorsReachThirdWith15sParentDeadline(t *testing.T) {
	const validBody = `[[["third.example"], "", "1.2.3.4"]]`

	t.Run("15s_parent_deadline_with_configured_mirror_timeout", func(t *testing.T) {
		var tried []string
		c := NewRuleSyncClient(nil, nil)
		c.MirrorTimeout = 60 * time.Millisecond
		c.Do = func(req *http.Request) (*http.Response, error) {
			tried = append(tried, req.URL.String())
			if req.URL.String() != "https://mirror2.test/rules.json" {
				<-req.Context().Done()
				return nil, req.Context().Err()
			}
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(strings.NewReader(validBody)),
			}, nil
		}

		parentCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()

		start := time.Now()
		_, _, src, err := c.Fetch(parentCtx, []string{
			"https://primary.test/rules.json",
			"https://mirror1.test/rules.json",
			"https://mirror2.test/rules.json",
		})
		elapsed := time.Since(start)
		if err != nil {
			t.Fatalf("Fetch() error = %v", err)
		}
		if src != "https://mirror2.test/rules.json" {
			t.Fatalf("src = %q, want mirror2", src)
		}
		if len(tried) != 3 {
			t.Fatalf("tried %d mirrors, want 3: %v", len(tried), tried)
		}
		if elapsed > 2*time.Second {
			t.Fatalf("Fetch() took %v; expected ~120ms", elapsed)
		}
	})

	t.Run("tight_parent_deadline_fair_division", func(t *testing.T) {
		var tried []string
		c := NewRuleSyncClient(nil, nil)
		// MirrorTimeout is much larger than the 360ms parent budget, so
		// fair division (~120ms each) must still allow mirror 3 to run and succeed.
		c.MirrorTimeout = 5 * time.Second
		c.Do = func(req *http.Request) (*http.Response, error) {
			tried = append(tried, req.URL.String())
			if req.URL.String() != "https://mirror2.test/rules.json" {
				<-req.Context().Done()
				return nil, req.Context().Err()
			}
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(strings.NewReader(validBody)),
			}, nil
		}

		parentCtx, cancel := context.WithTimeout(context.Background(), 360*time.Millisecond)
		defer cancel()

		_, _, src, err := c.Fetch(parentCtx, []string{
			"https://primary.test/rules.json",
			"https://mirror1.test/rules.json",
			"https://mirror2.test/rules.json",
		})
		if err != nil {
			t.Fatalf("Fetch() error = %v", err)
		}
		if src != "https://mirror2.test/rules.json" {
			t.Fatalf("src = %q, want mirror2", src)
		}
		if len(tried) != 3 {
			t.Fatalf("tried %d mirrors, want 3: %v", len(tried), tried)
		}
	})

	t.Run("default_5s_budget_math_for_15s_startup", func(t *testing.T) {
		c := NewRuleSyncClient(nil, nil)
		parentCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		parentDeadline, _ := parentCtx.Deadline()

		attemptCtx1, cancel1 := c.mirrorAttemptContext(parentCtx, 3)
		defer cancel1()
		d1, ok := attemptCtx1.Deadline()
		if !ok {
			t.Fatal("expected deadline on first mirror attempt")
		}
		if rem := time.Until(d1); rem < 4*time.Second || rem > 5*time.Second+100*time.Millisecond {
			t.Fatalf("first mirror budget = %v, want ~5s", rem)
		}

		attemptCtxLast, cancelLast := c.mirrorAttemptContext(parentCtx, 1)
		defer cancelLast()
		dLast, ok := attemptCtxLast.Deadline()
		if !ok || !dLast.Equal(parentDeadline) {
			t.Fatalf("final mirror deadline = %v, want parent deadline %v", dLast, parentDeadline)
		}
	})
}

func TestRuleSyncClient_ParentCancellationStopsImmediately(t *testing.T) {
	parentCtx, cancel := context.WithCancel(context.Background())

	var tried []string
	c := NewRuleSyncClient(nil, nil)
	c.MirrorTimeout = 5 * time.Second
	c.Do = func(req *http.Request) (*http.Response, error) {
		tried = append(tried, req.URL.String())
		cancel()
		<-req.Context().Done()
		return nil, req.Context().Err()
	}

	_, _, _, err := c.Fetch(parentCtx, []string{
		"https://primary.test/rules.json",
		"https://mirror1.test/rules.json",
		"https://mirror2.test/rules.json",
	})
	if err == nil {
		t.Fatal("expected error when parent context is canceled")
	}
	if len(tried) != 1 || tried[0] != "https://primary.test/rules.json" {
		t.Fatalf("expected loop to stop immediately on parent cancel, tried = %v", tried)
	}
}

func TestRuleSyncClient_SingleAndFinalMirrorGetFullParentBudget(t *testing.T) {
	const validBody = `[[["slow.example"], "", "1.2.3.4"]]`

	t.Run("single_url_exceeds_mirror_timeout", func(t *testing.T) {
		c := NewRuleSyncClient(nil, nil)
		c.MirrorTimeout = 40 * time.Millisecond
		c.Do = func(req *http.Request) (*http.Response, error) {
			select {
			case <-time.After(110 * time.Millisecond):
				return &http.Response{
					StatusCode: http.StatusOK,
					Body:       io.NopCloser(strings.NewReader(validBody)),
				}, nil
			case <-req.Context().Done():
				return nil, req.Context().Err()
			}
		}

		parentCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()

		_, _, src, err := c.Fetch(parentCtx, []string{"https://single.test/rules.json"})
		if err != nil {
			t.Fatalf("single-URL Fetch() failed prematurely: %v", err)
		}
		if src != "https://single.test/rules.json" {
			t.Fatalf("src = %q, want single.test", src)
		}
	})

	t.Run("final_mirror_exceeds_mirror_timeout", func(t *testing.T) {
		c := NewRuleSyncClient(nil, nil)
		c.MirrorTimeout = 40 * time.Millisecond
		c.Do = func(req *http.Request) (*http.Response, error) {
			if req.URL.String() == "https://primary.test/rules.json" {
				return nil, errors.New("connection refused")
			}
			select {
			case <-time.After(110 * time.Millisecond):
				return &http.Response{
					StatusCode: http.StatusOK,
					Body:       io.NopCloser(strings.NewReader(validBody)),
				}, nil
			case <-req.Context().Done():
				return nil, req.Context().Err()
			}
		}

		parentCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()

		_, _, src, err := c.Fetch(parentCtx, []string{
			"https://primary.test/rules.json",
			"https://final.test/rules.json",
		})
		if err != nil {
			t.Fatalf("final-mirror Fetch() failed prematurely: %v", err)
		}
		if src != "https://final.test/rules.json" {
			t.Fatalf("src = %q, want final.test", src)
		}
	})
}

func TestRuleSyncClient_HealthyPrimaryDoesNotSpeculate(t *testing.T) {
	const validBody = `[[["fast.example"], "", "1.2.3.4"]]`

	var tried []string
	c := NewRuleSyncClient(nil, nil)
	c.MirrorTimeout = 500 * time.Millisecond
	c.Do = func(req *http.Request) (*http.Response, error) {
		tried = append(tried, req.URL.String())
		return &http.Response{
			StatusCode: http.StatusOK,
			Body:       io.NopCloser(strings.NewReader(validBody)),
		}, nil
	}

	_, _, src, err := c.Fetch(context.Background(), []string{
		"https://primary.test/rules.json",
		"https://mirror1.test/rules.json",
		"https://mirror2.test/rules.json",
	})
	if err != nil {
		t.Fatalf("Fetch() error = %v", err)
	}
	if src != "https://primary.test/rules.json" {
		t.Fatalf("src = %q, want primary", src)
	}
	if len(tried) != 1 {
		t.Fatalf("expected only primary mirror to be contacted, tried = %v", tried)
	}
}

func TestRuleSyncClient_ResponseHeaderTimeoutAbortsStalledHeaders(t *testing.T) {
	unblock := make(chan struct{})
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-unblock:
		}
	}))
	defer func() {
		close(unblock)
		srv.Close()
	}()

	c := NewRuleSyncClient(loopbackRules(), nil)
	c.HTTP.Transport.(*http.Transport).ResponseHeaderTimeout = 80 * time.Millisecond

	start := time.Now()
	_, _, _, err := c.Fetch(context.Background(), []string{srv.URL + "/rules.json"})
	elapsed := time.Since(start)
	if err == nil {
		t.Fatal("expected timeout error when server stalls before sending headers")
	}
	if elapsed > 2*time.Second {
		t.Fatalf("stalled header request took %v; expected ResponseHeaderTimeout (~80ms)", elapsed)
	}
}
