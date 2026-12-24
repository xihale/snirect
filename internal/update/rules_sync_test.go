package update

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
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
