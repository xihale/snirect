package update

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
)

const (
	repoOwner     = "xihale"
	repoName      = "snirect"
	maxBody       = 8 << 20   // 8 MiB for JSON / checksums
	maxAssetBytes = 200 << 20 // 200 MiB for a release binary
	// Same window the single per_page=30 fetch covers; reaching it
	// means the caller's line has no stable release among the recent 30.
	maxReleaseScans = 30
)

// Variable rather than constant so tests can exercise multi-page scanning.
var releasesPerPage = 30 // releases fetched per /releases page

// Info is the result of checking GitHub Releases for a newer build.
type Info struct {
	Current      string
	Latest       string
	Newer        bool
	URL          string
	Notes        string
	AssetName    string
	AssetURL     string
	ChecksumsURL string
}

type ghRelease struct {
	TagName    string `json:"tag_name"`
	HTMLURL    string `json:"html_url"`
	Body       string `json:"body"`
	Draft      bool   `json:"draft"`
	Prerelease bool   `json:"prerelease"`
	Assets     []struct {
		Name               string `json:"name"`
		BrowserDownloadURL string `json:"browser_download_url"`
	} `json:"assets"`
}

// releaseTagPrefix is the tag line goos releases from. CLI, Android, and iOS
// ship independently from the same repo: v* for desktop, android-v* for
// Android, and ios-v* for iOS, so the lines never force a joint release.
func releaseTagPrefix(goos string) string {
	switch goos {
	case "android":
		return "android-v"
	case "ios":
		return "ios-v"
	default:
		return "v"
	}
}

// Check fetches the newest GitHub release of the caller's line (v* for CLI,
// android-v* for Android, ios-v* for iOS — /releases/latest would return
// whichever line published most recently) and compares it to current.
// goos/goarch select the release asset name (ignored for a missing asset:
// Check still succeeds so mobile apps can report "newer" without a matching
// asset). Draft releases are always skipped; prereleases are skipped unless
// current itself is a prerelease (alpha/beta/rc). The listing is fetched in
// releasesPerPage-sized pages (default 30, covering maxReleaseScans in one
// request) and any idle HTTP connections are closed when Check returns.
func (c *Client) Check(ctx context.Context, current, goos, goarch string) (*Info, error) {
	defer c.CloseIdleConnections()
	if c.APIBase == "" {
		c.APIBase = defaultAPIBase
	}
	ua := "snirect/" + current + " (+https://github.com/" + repoOwner + "/" + repoName + ")"
	prefix := releaseTagPrefix(goos)
	includePrerelease := isPrereleaseVersion(current)
	rel, err := c.findRelease(ctx, ua, prefix, includePrerelease)
	if err != nil {
		return nil, err
	}
	if rel == nil {
		if includePrerelease {
			return nil, fmt.Errorf("no release published for this line (%s*)", prefix)
		}
		return nil, fmt.Errorf("no stable release published for this line (%s*)", prefix)
	}

	// Report mobile lines as v1.5.0 (drop the android-/ios- discriminator) so
	// the version shown to the user matches the installed app version.
	tag := rel.TagName
	switch goos {
	case "android":
		tag = strings.TrimPrefix(tag, "android-")
	case "ios":
		tag = strings.TrimPrefix(tag, "ios-")
	}

	assetName := AssetName(goos, goarch, tag)
	info := &Info{
		Current:   current,
		Latest:    tag,
		Newer:     Newer(tag, current),
		URL:       rel.HTMLURL,
		Notes:     rel.Body,
		AssetName: assetName,
	}
	for _, a := range rel.Assets {
		switch a.Name {
		case assetName:
			info.AssetURL = a.BrowserDownloadURL
		case "checksums.txt":
			info.ChecksumsURL = a.BrowserDownloadURL
		}
	}
	return info, nil
}

// findRelease returns the newest matching release whose tag carries prefix.
// The release lines interleave in one /releases listing, so the page head may
// hold none of the caller's line: fetch pages of releasesPerPage until a match,
// the end of the list, or the maxReleaseScans window.
func (c *Client) findRelease(ctx context.Context, ua, prefix string, includePrerelease bool) (*ghRelease, error) {
	apiBase := strings.TrimRight(c.APIBase, "/")
	for page := 1; page*releasesPerPage <= maxReleaseScans; page++ {
		url := fmt.Sprintf("%s/repos/%s/%s/releases?per_page=%d&page=%d",
			apiBase, repoOwner, repoName, releasesPerPage, page)
		resp, err := c.get(ctx, url, ua)
		if err != nil {
			return nil, fmt.Errorf("check update: %w", err)
		}
		body, readErr := io.ReadAll(io.LimitReader(resp.Body, maxBody))
		resp.Body.Close()
		if readErr != nil {
			return nil, fmt.Errorf("check update: read body: %w", readErr)
		}
		if resp.StatusCode != http.StatusOK {
			msg := strings.TrimSpace(string(body))
			if msg == "" {
				msg = resp.Status
			}
			return nil, fmt.Errorf("github releases: %s", msg)
		}
		var rels []ghRelease
		if err := json.Unmarshal(body, &rels); err != nil {
			return nil, fmt.Errorf("check update: parse releases: %w", err)
		}
		for i := range rels {
			r := &rels[i]
			if r.Draft || r.TagName == "" {
				continue
			}
			if r.Prerelease && !includePrerelease {
				continue
			}
			if strings.HasPrefix(r.TagName, prefix) {
				return r, nil
			}
		}
		if len(rels) < releasesPerPage {
			break // short page: end of the list
		}
	}
	return nil, nil
}

// Check is a convenience wrapper around New().Check.
func Check(ctx context.Context, current, goos, goarch string) (*Info, error) {
	return New().Check(ctx, current, goos, goarch)
}

// androidABI maps a Go arch to the Android ABI segment of release asset
// names (release-android.yml builds arm64 and x86_64 APKs).
var androidABI = map[string]string{
	"arm64": "arm64",
	"amd64": "x86_64",
	"386":   "x86",
}

// AssetName is the release filename for a GOOS/GOARCH pair, matching
// Makefile crossAll / release-android.yml / iOS IPA packaging. Android and iOS
// tags carry an android-/ios- prefix that the asset name drops. Unknown mobile
// arches get "" — Check then reports Newer without a downloadable asset.
func AssetName(goos, goarch, tag string) string {
	switch goos {
	case "android":
		if abi := androidABI[goarch]; abi != "" {
			tag = strings.TrimPrefix(tag, "android-")
			return "snirect-android-" + abi + "-" + tag + ".apk"
		}
		return ""
	case "ios":
		if goarch == "arm64" {
			tag = strings.TrimPrefix(tag, "ios-")
			return "snirect-ios-arm64-" + tag + ".ipa"
		}
		return ""
	}
	ext := ""
	if goos == "windows" {
		ext = ".exe"
	}
	return "snirect-" + goos + "-" + goarch + ext
}
