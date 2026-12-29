package update

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestNewer(t *testing.T) {
	cases := []struct {
		latest, current string
		want            bool
	}{
		{"v1.6.0", "v1.5.0", true},
		{"v1.5.0", "v1.5.0", false},
		{"v1.5.0", "v1.5.0-12-gabc", false},
		{"v1.6.0", "v1.5.0-12-gabc", true},
		{"v1.5.0", "0.0.0-dev", true},
		{"1.5.1", "v1.5.0", true},
		{"v1.4.9", "v1.5.0", false},
		{"v2.0.0", "v1.9.9", true},
		{"", "v1.0.0", false},
		{"v1.0.0", "", true},
		{"v1.0.0-beta", "0.9.0", true},
		// android-v* line compares by the same major.minor.patch.
		{"android-v1.6.0", "v1.5.0", true},
		{"android-v1.5.0", "v1.5.0", false},
		{"android-v1.5.0", "android-v1.5.0-4-gabc", false},
		{"android-v1.4.9", "v1.5.0", false},
		// ios-v* line and prerelease ordering: 0.1.0-beta.1 < 0.1.0-beta.2 < 0.1.0.
		{"ios-v0.1.0-beta.2", "0.1.0-beta.1", true},
		{"ios-v0.1.0-beta.2", "ios-v0.1.0-beta.1", true},
		{"ios-v0.1.0-beta.1", "0.1.0-beta.2", false},
		{"ios-v0.1.0-beta.1", "0.1.0-beta.1", false},
		{"ios-v0.1.0", "0.1.0-beta.2", true},
		{"ios-v0.1.0", "ios-v0.1.0-beta.1", true},
		{"ios-v0.1.0-beta.2", "0.1.0", false},
		{"ios-v0.1.0-rc.1", "0.1.0-beta.2", true},
		{"ios-v0.1.0-beta.1", "0.1.0-alpha.2", true},
		{"ios-v0.1.0-beta.1", "ios-v0.1.0-beta.1-3-gabc", false},
		{"ios-v0.2.0", "v0.1.0", true},
	}
	for _, tc := range cases {
		got := Newer(tc.latest, tc.current)
		if got != tc.want {
			t.Errorf("Newer(%q, %q) = %v, want %v", tc.latest, tc.current, got, tc.want)
		}
	}
}

func TestAssetName(t *testing.T) {
	cases := []struct {
		goos, goarch, tag, want string
	}{
		{"linux", "amd64", "v1.5.0", "snirect-linux-amd64"},
		{"linux", "arm64", "v1.5.0", "snirect-linux-arm64"},
		{"darwin", "arm64", "v1.5.0", "snirect-darwin-arm64"},
		{"windows", "amd64", "v1.5.0", "snirect-windows-amd64.exe"},
		{"windows", "arm64", "v1.0.0", "snirect-windows-arm64.exe"},
		{"android", "arm64", "v1.5.0", "snirect-android-arm64-v1.5.0.apk"},
		{"android", "amd64", "v1.5.0", "snirect-android-x86_64-v1.5.0.apk"},
		{"android", "386", "v1.5.0", "snirect-android-x86-v1.5.0.apk"},
		{"android", "wasm", "v1.5.0", ""},
		// android line tags carry the android- prefix; asset names drop it.
		{"android", "arm64", "android-v1.6.0", "snirect-android-arm64-v1.6.0.apk"},
		{"android", "amd64", "android-v1.6.0", "snirect-android-x86_64-v1.6.0.apk"},
		// ios line tags carry the ios- prefix; asset names drop it.
		{"ios", "arm64", "v0.1.0-beta.1", "snirect-ios-arm64-v0.1.0-beta.1.ipa"},
		{"ios", "arm64", "ios-v0.1.0-beta.1", "snirect-ios-arm64-v0.1.0-beta.1.ipa"},
		{"ios", "arm64", "ios-v0.1.0", "snirect-ios-arm64-v0.1.0.ipa"},
		{"ios", "amd64", "ios-v0.1.0", ""},
	}
	for _, tc := range cases {
		got := AssetName(tc.goos, tc.goarch, tc.tag)
		if got != tc.want {
			t.Errorf("AssetName(%q,%q,%q) = %q, want %q", tc.goos, tc.goarch, tc.tag, got, tc.want)
		}
	}
}

func TestParseChecksums(t *testing.T) {
	const hash = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	text := hash + "  snirect-linux-amd64\n" +
		strings.ToUpper(hash) + " *snirect-windows-amd64.exe\n"
	got, ok := parseChecksums(text, "snirect-linux-amd64")
	if !ok || got != hash {
		t.Errorf("linux: got %q %v", got, ok)
	}
	got, ok = parseChecksums(text, "snirect-windows-amd64.exe")
	if !ok || !strings.EqualFold(got, hash) {
		t.Errorf("windows: got %q %v", got, ok)
	}
	if _, ok := parseChecksums(text, "missing"); ok {
		t.Error("missing name should not match")
	}
}

func TestCheckAndDownload(t *testing.T) {
	payload := []byte("snirect-fake-binary")
	sum := sha256.Sum256(payload)
	hexSum := hex.EncodeToString(sum[:])

	mux := http.NewServeMux()
	// The two release lines (android-v* newest first) share one list; each
	// platform must pick its own line, skipping prereleases and drafts.
	mux.HandleFunc("/repos/xihale/snirect/releases", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("User-Agent") == "" {
			t.Error("missing User-Agent")
		}
		fmt.Fprintf(w, `[
			{"tag_name": "android-v1.6.0", "html_url": "https://example/releases/android-v1.6.0", "body": "app notes",
			 "assets": [{"name": "snirect-android-arm64-v1.6.0.apk", "browser_download_url": "https://%s/snirect-android-arm64-v1.6.0.apk"}]},
			{"tag_name": "v1.9.0", "prerelease": true},
			{"tag_name": "v1.5.0", "html_url": "https://example/releases/v1.5.0", "body": "notes",
			 "assets": [
				{"name": "snirect-linux-amd64", "browser_download_url": "https://%s/snirect-linux-amd64"},
				{"name": "checksums.txt", "browser_download_url": "https://%s/checksums.txt"}
			 ]}
		]`, r.Host, r.Host, r.Host)
	})
	mux.HandleFunc("/checksums.txt", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "%s  snirect-linux-amd64\n", hexSum)
	})
	mux.HandleFunc("/snirect-linux-amd64", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(payload)
	})
	srv := httptest.NewTLSServer(mux)
	defer srv.Close()

	c := &Client{APIBase: srv.URL, Do: srv.Client().Do}
	info, err := c.Check(context.Background(), "0.0.0-dev", "linux", "amd64")
	if err != nil {
		t.Fatal(err)
	}
	if !info.Newer || info.Latest != "v1.5.0" || info.AssetName != "snirect-linux-amd64" {
		t.Fatalf("cli check must pick the v* line, not android-v*: %+v", info)
	}
	if info.AssetURL == "" || info.ChecksumsURL == "" {
		t.Fatalf("missing asset urls: %+v", info)
	}

	// An install from before the split reports its old shared-tag version.
	android, err := c.Check(context.Background(), "v1.5.0", "android", "arm64")
	if err != nil {
		t.Fatal(err)
	}
	if !android.Newer || android.Latest != "v1.6.0" {
		t.Fatalf("android check must pick the android-v* line: %+v", android)
	}
	if android.AssetName != "snirect-android-arm64-v1.6.0.apk" || android.AssetURL == "" {
		t.Fatalf("android apk asset mismatch: %+v", android)
	}

	dest := filepath.Join(t.TempDir(), "snirect")
	if err := c.Download(context.Background(), info, dest); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(dest)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(payload) {
		t.Fatalf("downloaded %q", got)
	}
}

func TestDownloadRejectsBadHash(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/checksums.txt", func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "0000000000000000000000000000000000000000000000000000000000000000  snirect-linux-amd64\n")
	})
	mux.HandleFunc("/bin", func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "hello")
	})
	srv := httptest.NewTLSServer(mux)
	defer srv.Close()

	c := &Client{Do: srv.Client().Do}
	info := &Info{
		Current:      "0.0.0-dev",
		AssetName:    "snirect-linux-amd64",
		AssetURL:     srv.URL + "/bin",
		ChecksumsURL: srv.URL + "/checksums.txt",
	}
	dest := filepath.Join(t.TempDir(), "snirect")
	if err := c.Download(context.Background(), info, dest); err == nil {
		t.Fatal("expected sha256 mismatch")
	}
	if _, err := os.Stat(dest); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("failed download must not leave dest")
	}
}

func TestCheckSkipsDraft(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, `[{"tag_name":"v1.0.0","draft":true},{"tag_name":"android-v2.0.0"}]`)
	}))
	defer srv.Close()
	c := &Client{APIBase: srv.URL, Do: srv.Client().Do}
	if _, err := c.Check(context.Background(), "0.0.0", "linux", "amd64"); err == nil {
		t.Fatal("expected error: only a draft v* release exists")
	}
}

func withReleasesPerPage(t *testing.T, n int) {
	t.Helper()
	prev := releasesPerPage
	releasesPerPage = n
	t.Cleanup(func() {
		releasesPerPage = prev
	})
}

func TestCheckPagesUntilLineMatch(t *testing.T) {
	t.Run("default_per_page_30_single_request", func(t *testing.T) {
		var pages []string
		var feed strings.Builder
		feed.WriteByte('[')
		for i := range 29 {
			if i > 0 {
				feed.WriteByte(',')
			}
			if i%2 == 0 {
				fmt.Fprintf(&feed, `{"tag_name":"android-v1.6.%d"}`, 29-i)
			} else {
				fmt.Fprintf(&feed, `{"tag_name":"ios-v0.2.%d"}`, 29-i)
			}
		}
		feed.WriteString(`,{"tag_name":"v1.6.0","html_url":"https://example/releases/v1.6.0","body":"notes"}]`)

		mux := http.NewServeMux()
		mux.HandleFunc("/repos/xihale/snirect/releases", func(w http.ResponseWriter, r *http.Request) {
			if got := r.URL.Query().Get("per_page"); got != "30" {
				t.Errorf("per_page = %q, want 30", got)
			}
			pages = append(pages, r.URL.Query().Get("page"))
			_, _ = io.WriteString(w, feed.String())
		})
		srv := httptest.NewTLSServer(mux)
		defer srv.Close()

		c := &Client{APIBase: srv.URL, Do: srv.Client().Do}
		info, err := c.Check(context.Background(), "v1.5.0", "linux", "amd64")
		if err != nil {
			t.Fatal(err)
		}
		if !info.Newer || info.Latest != "v1.6.0" {
			t.Fatalf("check must find the v* release at slot 30: %+v", info)
		}
		if strings.Join(pages, ",") != "1" {
			t.Fatalf("requested pages = [%s], want [1] — 30-release window must resolve in one request", strings.Join(pages, ","))
		}
	})

	t.Run("paginates_when_per_page_below_max_scans", func(t *testing.T) {
		withReleasesPerPage(t, 5)
		var pages []string
		mux := http.NewServeMux()
		mux.HandleFunc("/repos/xihale/snirect/releases", func(w http.ResponseWriter, r *http.Request) {
			if got := r.URL.Query().Get("per_page"); got != "5" {
				t.Errorf("per_page = %q, want 5", got)
			}
			pages = append(pages, r.URL.Query().Get("page"))
			switch r.URL.Query().Get("page") {
			case "1":
				// A full page of only the other line forces the second request.
				io.WriteString(w, `[
					{"tag_name":"android-v1.6.4"},{"tag_name":"android-v1.6.3"},
					{"tag_name":"android-v1.6.2"},{"tag_name":"android-v1.6.1"},
					{"tag_name":"android-v1.6.0"}]`)
			default:
				io.WriteString(w, `[{"tag_name":"v1.6.0","html_url":"https://example/releases/v1.6.0","body":"notes"}]`)
			}
		})
		srv := httptest.NewTLSServer(mux)
		defer srv.Close()

		c := &Client{APIBase: srv.URL, Do: srv.Client().Do}
		info, err := c.Check(context.Background(), "v1.5.0", "linux", "amd64")
		if err != nil {
			t.Fatal(err)
		}
		if !info.Newer || info.Latest != "v1.6.0" {
			t.Fatalf("paged check must find the v* release on page 2: %+v", info)
		}
		if strings.Join(pages, ",") != "1,2" {
			t.Fatalf("requested pages = [%s], want 1,2 — must stop once the line is found", strings.Join(pages, ","))
		}
	})
}

func TestClientCheckReusesConnectionAndClosesIdle(t *testing.T) {
	withReleasesPerPage(t, 5)

	var reqCount atomic.Int32
	var newConns atomic.Int32
	closedCh := make(chan struct{}, 8)

	mux := http.NewServeMux()
	mux.HandleFunc("/repos/xihale/snirect/releases", func(w http.ResponseWriter, r *http.Request) {
		reqCount.Add(1)
		switch r.URL.Query().Get("page") {
		case "1":
			_, _ = io.WriteString(w, `[
				{"tag_name":"android-v1.6.4"},{"tag_name":"android-v1.6.3"},
				{"tag_name":"android-v1.6.2"},{"tag_name":"android-v1.6.1"},
				{"tag_name":"android-v1.6.0"}]`)
		default:
			_, _ = io.WriteString(w, `[{"tag_name":"v1.6.0","html_url":"https://example/releases/v1.6.0","body":"notes"}]`)
		}
	})

	srv := httptest.NewUnstartedServer(mux)
	srv.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		switch state {
		case http.StateNew:
			newConns.Add(1)
		case http.StateClosed:
			select {
			case closedCh <- struct{}{}:
			default:
			}
		}
	}
	srv.StartTLS()
	defer srv.Close()

	c := New()
	c.Rules = loopbackRules()
	c.APIBase = srv.URL
	c.HTTP.Transport = newTransport(c.Rules, nil, true)

	info, err := c.Check(context.Background(), "v1.5.0", "linux", "amd64")
	if err != nil {
		t.Fatalf("first Check() error = %v", err)
	}
	if !info.Newer || info.Latest != "v1.6.0" {
		t.Fatalf("unexpected Check info: %+v", info)
	}
	if got := reqCount.Load(); got != 2 {
		t.Fatalf("HTTP requests = %d, want 2", got)
	}
	if got := newConns.Load(); got != 1 {
		t.Fatalf("TCP/TLS connections = %d, want 1 (paginated requests must reuse keep-alive connection)", got)
	}

	// Client.Check defers CloseIdleConnections(), so the server must observe the
	// keep-alive socket closing once Check returns.
	select {
	case <-closedCh:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for idle connection to close after Check returned")
	}

	// A subsequent Check must dial a fresh connection because the idle socket was closed.
	if _, err := c.Check(context.Background(), "v1.5.0", "linux", "amd64"); err != nil {
		t.Fatalf("second Check() error = %v", err)
	}
	if got := newConns.Load(); got != 2 {
		t.Fatalf("TCP/TLS connections after second Check = %d, want 2", got)
	}
}

func TestCheckIOSLineAndPrerelease(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/repos/xihale/snirect/releases", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, `[
			{"tag_name": "v2.0.0", "html_url": "https://example/releases/v2.0.0"},
			{"tag_name": "android-v1.8.0", "html_url": "https://example/releases/android-v1.8.0"},
			{"tag_name": "ios-v0.2.0-beta.2", "prerelease": true, "html_url": "https://example/releases/ios-v0.2.0-beta.2",
			 "assets": [
				{"name": "snirect-ios-arm64-v0.2.0-beta.2.ipa", "browser_download_url": "https://%s/beta2.ipa"},
				{"name": "checksums.txt", "browser_download_url": "https://%s/checksums.txt"}
			 ]},
			{"tag_name": "ios-v0.1.0", "html_url": "https://example/releases/ios-v0.1.0",
			 "assets": [
				{"name": "snirect-ios-arm64-v0.1.0.ipa", "browser_download_url": "https://%s/stable.ipa"},
				{"name": "checksums.txt", "browser_download_url": "https://%s/checksums.txt"}
			 ]}
		]`, r.Host, r.Host, r.Host, r.Host)
	})
	srv := httptest.NewTLSServer(mux)
	defer srv.Close()

	c := &Client{APIBase: srv.URL, Do: srv.Client().Do}

	// Stable current version skips ios-v0.2.0-beta.2 and picks ios-v0.1.0.
	stable, err := c.Check(context.Background(), "v0.0.9", "ios", "arm64")
	if err != nil {
		t.Fatal(err)
	}
	if !stable.Newer || stable.Latest != "v0.1.0" || stable.AssetName != "snirect-ios-arm64-v0.1.0.ipa" || stable.AssetURL == "" {
		t.Fatalf("stable iOS check mismatch: %+v", stable)
	}

	// Beta current version includes prereleases and upgrades beta.1 -> beta.2.
	beta, err := c.Check(context.Background(), "0.2.0-beta.1", "ios", "arm64")
	if err != nil {
		t.Fatal(err)
	}
	if !beta.Newer || beta.Latest != "v0.2.0-beta.2" || beta.AssetName != "snirect-ios-arm64-v0.2.0-beta.2.ipa" || beta.AssetURL == "" {
		t.Fatalf("beta iOS check mismatch: %+v", beta)
	}

	// Same beta version is not newer.
	sameBeta, err := c.Check(context.Background(), "v0.2.0-beta.2", "ios", "arm64")
	if err != nil {
		t.Fatal(err)
	}
	if sameBeta.Newer || sameBeta.Latest != "v0.2.0-beta.2" {
		t.Fatalf("same beta should not report newer: %+v", sameBeta)
	}
}
