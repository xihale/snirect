package update

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xihale/snirect/internal/rules"
)

func loopbackRules() *rules.Rules {
	r := rules.NewRules()
	// Allow ephemeral self-signed httptest.NewTLSServer certificates on loopback.
	r.CertVerify["127.0.0.1"] = false
	r.CertVerify["::1"] = false
	return r
}

func TestRequireHTTPSURL(t *testing.T) {
	valid := []string{
		"https://example.com/rules.json",
		"HTTPS://example.com:8443/path?a=1",
		"https://127.0.0.1:443/asset",
		"https://[::1]:8443/asset",
	}
	for _, raw := range valid {
		u, err := url.Parse(raw)
		if err != nil {
			t.Fatalf("url.Parse(%q): %v", raw, err)
		}
		if err := requireHTTPSURL(u); err != nil {
			t.Errorf("requireHTTPSURL(%q) = %v, want nil", raw, err)
		}
	}

	invalid := []string{
		"",
		"http://example.com/rules.json",
		"ftp://example.com/rules.json",
		"example.com/rules.json",
		"https:///no-host",
		"https://:443/no-host",
	}
	for _, raw := range invalid {
		u, err := url.Parse(raw)
		if err != nil {
			continue
		}
		if err := requireHTTPSURL(u); err == nil {
			t.Errorf("requireHTTPSURL(%q) = nil, want error", raw)
		}
	}
	if err := requireHTTPSURL(nil); err == nil {
		t.Error("requireHTTPSURL(nil) = nil, want error")
	}
}

func TestTransports_RejectCleartextDialAndPreserveFlags(t *testing.T) {
	var hits atomic.Int32
	httpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer httpSrv.Close()

	transports := []struct {
		name string
		tr   *http.Transport
	}{
		{"newTransport_keepalive", newTransport(loopbackRules(), nil, true)},
		{"newTransport_no_keepalive", newTransport(loopbackRules(), nil, false)},
		{"newTransport_custom_dialer", newTransport(loopbackRules(), &net.Dialer{Timeout: 5 * time.Second}, false)},
	}

	for _, tc := range transports {
		t.Run(tc.name, func(t *testing.T) {
			if tc.tr.Proxy != nil {
				t.Fatalf("%s: Proxy must be nil", tc.name)
			}
			if tc.tr.ForceAttemptHTTP2 {
				t.Fatalf("%s: ForceAttemptHTTP2 must be false", tc.name)
			}
			if tc.tr.DialContext == nil {
				t.Fatalf("%s: DialContext must be set to fail closed", tc.name)
			}
			if _, err := tc.tr.DialContext(context.Background(), "tcp", httpSrv.Listener.Addr().String()); err == nil {
				t.Fatalf("%s: DialContext succeeded on cleartext target, want error", tc.name)
			}

			req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, httpSrv.URL+"/plain", nil)
			if err != nil {
				t.Fatal(err)
			}
			resp, err := tc.tr.RoundTrip(req)
			if err == nil {
				resp.Body.Close()
				t.Fatalf("%s: RoundTrip succeeded for cleartext HTTP request, want error", tc.name)
			}
		})
	}

	if got := hits.Load(); got != 0 {
		t.Fatalf("cleartext HTTP server received %d requests, want 0", got)
	}
}

func TestRuleSyncClient_EnforcesHTTPSOnDirectURLsAndRedirects(t *testing.T) {
	const validRules = `[[["example.com"], "", "1.2.3.4"]]`

	var httpHits atomic.Int32
	httpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		httpHits.Add(1)
		_, _ = w.Write([]byte(validRules))
	}))
	defer httpSrv.Close()

	var httpsSrv *httptest.Server
	mux := http.NewServeMux()
	mux.HandleFunc("/rules.json", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(validRules))
	})
	mux.HandleFunc("/redirect-https", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, httpsSrv.URL+"/rules.json", http.StatusFound)
	})
	for _, code := range []int{http.StatusMovedPermanently, http.StatusFound, http.StatusTemporaryRedirect, http.StatusPermanentRedirect} {
		status := code
		mux.HandleFunc(fmt.Sprintf("/redirect-http-%d", status), func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, httpSrv.URL+"/Cealing-Host.json", status)
		})
	}
	mux.HandleFunc("/redirect-loop", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, httpsSrv.URL+"/redirect-loop", http.StatusFound)
	})
	httpsSrv = httptest.NewTLSServer(mux)
	defer httpsSrv.Close()

	clients := []struct {
		name   string
		client *RuleSyncClient
	}{
		{"default_transport", NewRuleSyncClient(loopbackRules(), nil)},
		{"custom_dialer", NewRuleSyncClient(loopbackRules(), &net.Dialer{Timeout: 5 * time.Second})},
	}

	for _, cc := range clients {
		t.Run(cc.name, func(t *testing.T) {
			cachePath := filepath.Join(t.TempDir(), "rules_upstream.json")
			original := `[[["existing.example"], "", "9.9.9.9"]]`
			if err := os.WriteFile(cachePath, []byte(original), 0o600); err != nil {
				t.Fatal(err)
			}

			// Direct http:// URL must fail without opening a connection or touching cache.
			if _, err := cc.client.SyncToFile(context.Background(), []string{httpSrv.URL + "/Cealing-Host.json"}, cachePath, false); err == nil {
				t.Fatal("SyncToFile succeeded on direct http:// URL, want error")
			}

			// HTTPS -> HTTP redirects (301, 302, 307, 308) must be aborted.
			for _, status := range []int{http.StatusMovedPermanently, http.StatusFound, http.StatusTemporaryRedirect, http.StatusPermanentRedirect} {
				u := fmt.Sprintf("%s/redirect-http-%d", httpsSrv.URL, status)
				if _, err := cc.client.SyncToFile(context.Background(), []string{u}, cachePath, false); err == nil {
					t.Fatalf("SyncToFile followed %d HTTPS->HTTP redirect, want error", status)
				}
			}

			// Infinite HTTPS redirect loop must stop at Go's 10-redirect limit.
			if _, err := cc.client.SyncToFile(context.Background(), []string{httpsSrv.URL + "/redirect-loop"}, cachePath, false); err == nil || !strings.Contains(err.Error(), "10 redirects") {
				t.Fatalf("SyncToFile loop error = %v, want 10-redirect limit error", err)
			}

			// Cache must remain unmodified after all rejected requests.
			afterReject, err := os.ReadFile(cachePath)
			if err != nil {
				t.Fatal(err)
			}
			if string(afterReject) != original {
				t.Fatalf("cache modified after rejected requests: got %q", string(afterReject))
			}

			// Valid HTTPS -> HTTPS redirect must succeed and update cache.
			res, err := cc.client.SyncToFile(context.Background(), []string{httpsSrv.URL + "/redirect-https"}, cachePath, false)
			if err != nil {
				t.Fatalf("SyncToFile on valid HTTPS->HTTPS redirect failed: %v", err)
			}
			if !res.Changed || res.HostsCount != 1 {
				t.Fatalf("unexpected sync result: %+v", res)
			}
			afterOK, err := os.ReadFile(cachePath)
			if err != nil {
				t.Fatal(err)
			}
			if string(afterOK) != validRules {
				t.Fatalf("cache = %q, want %q", string(afterOK), validRules)
			}
		})
	}

	if got := httpHits.Load(); got != 0 {
		t.Fatalf("cleartext HTTP server received %d rule requests, want 0", got)
	}
}

func TestUpdateClient_EnforcesHTTPSOnDirectURLsAndRedirects(t *testing.T) {
	payload := []byte("snirect-verified-https-binary")
	sum := sha256.Sum256(payload)
	hexSum := hex.EncodeToString(sum[:])

	var httpReleaseHits, httpChecksumHits, httpAssetHits atomic.Int32
	httpMux := http.NewServeMux()
	httpMux.HandleFunc("/repos/xihale/snirect/releases", func(w http.ResponseWriter, r *http.Request) {
		httpReleaseHits.Add(1)
		_, _ = w.Write([]byte(`[{"tag_name":"v9.9.9"}]`))
	})
	httpMux.HandleFunc("/checksums.txt", func(w http.ResponseWriter, r *http.Request) {
		httpChecksumHits.Add(1)
		fmt.Fprintf(w, "%s  snirect-linux-amd64\n", hexSum)
	})
	httpMux.HandleFunc("/asset", func(w http.ResponseWriter, r *http.Request) {
		httpAssetHits.Add(1)
		_, _ = w.Write(payload)
	})
	httpSrv := httptest.NewServer(httpMux)
	defer httpSrv.Close()

	var httpsSrv *httptest.Server
	httpsMux := http.NewServeMux()
	httpsMux.HandleFunc("/repos/xihale/snirect/releases", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, `[{"tag_name":"v2.0.0","html_url":"https://example/releases/v2.0.0","assets":[
			{"name":"snirect-linux-amd64","browser_download_url":"%s/redirect-https-asset"},
			{"name":"checksums.txt","browser_download_url":"%s/redirect-https-checksums"}
		]}]`, httpsSrv.URL, httpsSrv.URL)
	})
	httpsMux.HandleFunc("/redirect-https-api/repos/xihale/snirect/releases", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, httpsSrv.URL+"/repos/xihale/snirect/releases", http.StatusFound)
	})
	for _, code := range []int{http.StatusMovedPermanently, http.StatusFound, http.StatusTemporaryRedirect, http.StatusPermanentRedirect} {
		status := code
		httpsMux.HandleFunc(fmt.Sprintf("/redirect-http-%d/repos/xihale/snirect/releases", status), func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, httpSrv.URL+"/repos/xihale/snirect/releases", status)
		})
		httpsMux.HandleFunc(fmt.Sprintf("/redirect-http-checksums-%d", status), func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, httpSrv.URL+"/checksums.txt", status)
		})
		httpsMux.HandleFunc(fmt.Sprintf("/redirect-http-asset-%d", status), func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, httpSrv.URL+"/asset", status)
		})
	}
	httpsMux.HandleFunc("/checksums.txt", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "%s  snirect-linux-amd64\n", hexSum)
	})
	httpsMux.HandleFunc("/asset", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(payload)
	})
	httpsMux.HandleFunc("/redirect-https-checksums", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, httpsSrv.URL+"/checksums.txt", http.StatusFound)
	})
	httpsMux.HandleFunc("/redirect-https-asset", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, httpsSrv.URL+"/asset", http.StatusFound)
	})
	httpsSrv = httptest.NewTLSServer(httpsMux)
	defer httpsSrv.Close()

	newClient := func() *Client {
		c := New()
		c.Rules = loopbackRules()
		c.HTTP.Transport = newTransport(c.Rules, nil, true)
		return c
	}

	// Check: direct http:// APIBase must fail.
	c := newClient()
	c.APIBase = httpSrv.URL
	if _, err := c.Check(context.Background(), "v1.0.0", "linux", "amd64"); err == nil {
		t.Fatal("Check succeeded on direct http:// APIBase, want error")
	}

	// Check: HTTPS -> HTTP redirects (301, 302, 307, 308) must fail.
	for _, status := range []int{http.StatusMovedPermanently, http.StatusFound, http.StatusTemporaryRedirect, http.StatusPermanentRedirect} {
		c.APIBase = fmt.Sprintf("%s/redirect-http-%d", httpsSrv.URL, status)
		if _, err := c.Check(context.Background(), "v1.0.0", "linux", "amd64"); err == nil {
			t.Fatalf("Check followed %d HTTPS->HTTP redirect, want error", status)
		}
	}

	// Check: valid HTTPS -> HTTPS redirect must succeed.
	c.APIBase = httpsSrv.URL + "/redirect-https-api"
	info, err := c.Check(context.Background(), "v1.0.0", "linux", "amd64")
	if err != nil {
		t.Fatalf("Check on valid HTTPS->HTTPS redirect failed: %v", err)
	}
	if !info.Newer || info.Latest != "v2.0.0" {
		t.Fatalf("unexpected Check info: %+v", info)
	}

	// Download: direct http:// ChecksumsURL and AssetURL must fail and write no binary.
	badCases := []struct {
		name         string
		checksumsURL string
		assetURL     string
	}{
		{"direct_http_checksums", httpSrv.URL + "/checksums.txt", httpsSrv.URL + "/asset"},
		{"direct_http_asset", httpsSrv.URL + "/checksums.txt", httpSrv.URL + "/asset"},
		{"redirect_301_checksums", httpsSrv.URL + "/redirect-http-checksums-301", httpsSrv.URL + "/asset"},
		{"redirect_302_checksums", httpsSrv.URL + "/redirect-http-checksums-302", httpsSrv.URL + "/asset"},
		{"redirect_307_checksums", httpsSrv.URL + "/redirect-http-checksums-307", httpsSrv.URL + "/asset"},
		{"redirect_308_checksums", httpsSrv.URL + "/redirect-http-checksums-308", httpsSrv.URL + "/asset"},
		{"redirect_301_asset", httpsSrv.URL + "/checksums.txt", httpsSrv.URL + "/redirect-http-asset-301"},
		{"redirect_302_asset", httpsSrv.URL + "/checksums.txt", httpsSrv.URL + "/redirect-http-asset-302"},
		{"redirect_307_asset", httpsSrv.URL + "/checksums.txt", httpsSrv.URL + "/redirect-http-asset-307"},
		{"redirect_308_asset", httpsSrv.URL + "/checksums.txt", httpsSrv.URL + "/redirect-http-asset-308"},
	}

	withGuard(t, 1, time.Second, time.Hour, 0)
	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			dest := filepath.Join(t.TempDir(), "snirect")
			err := c.Download(context.Background(), &Info{
				Current:      "v1.0.0",
				AssetName:    "snirect-linux-amd64",
				ChecksumsURL: tc.checksumsURL,
				AssetURL:     tc.assetURL,
			}, dest)
			if err == nil {
				t.Fatalf("Download(%s) succeeded, want error", tc.name)
			}
			if _, statErr := os.Stat(dest); !errors.Is(statErr, os.ErrNotExist) {
				t.Fatalf("Download(%s) created destination file on error", tc.name)
			}
		})
	}

	// Download: valid HTTPS -> HTTPS redirects on both checksums and asset must succeed.
	dest := filepath.Join(t.TempDir(), "snirect")
	if err := c.Download(context.Background(), info, dest); err != nil {
		t.Fatalf("Download on valid HTTPS->HTTPS redirects failed: %v", err)
	}
	got, err := os.ReadFile(dest)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(payload) {
		t.Fatalf("downloaded %q, want %q", got, payload)
	}

	if httpReleaseHits.Load() != 0 || httpChecksumHits.Load() != 0 || httpAssetHits.Load() != 0 {
		t.Fatalf("cleartext HTTP server hits = (releases=%d, checksums=%d, asset=%d), want all 0",
			httpReleaseHits.Load(), httpChecksumHits.Load(), httpAssetHits.Load())
	}
}
