package config

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func writeTempConfig(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.toml")
	if err := os.WriteFile(path, []byte(content), 0644); err != nil {
		t.Fatalf("write config: %v", err)
	}
	return path
}

// TestLoadConfig_LegacyCheckHostname pins the backward-compatible mapping of
// the old union-typed check_hostname value onto the canonical enum + allow
// list. Users' existing config files must keep working unchanged.
func TestLoadConfig_LegacyCheckHostname(t *testing.T) {
	tests := []struct {
		name      string
		toml      string
		wantMode  string
		wantAllow []string
	}{
		{"bool false", "check_hostname = false\n", "off", nil},
		{"bool true", "check_hostname = true\n", "loose", nil},
		{"string false", "check_hostname = \"false\"\n", "off", nil},
		{"string true", "check_hostname = \"true\"\n", "loose", nil},
		{"strict", "check_hostname = \"strict\"\n", "strict", nil},
		{"bare domain", "check_hostname = \"example.com\"\n", "loose", []string{"example.com"}},
		{"domain list", "check_hostname = [\"a.com\", \"b.com\"]\n", "loose", []string{"a.com", "b.com"}},
		{"canonical off", "check_hostname = \"off\"\n", "off", nil},
		{"canonical loose", "check_hostname = \"loose\"\n", "loose", nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := LoadConfig(writeTempConfig(t, tc.toml))
			if err != nil {
				t.Fatalf("LoadConfig: %v", err)
			}
			if cfg.CheckHostname != tc.wantMode {
				t.Fatalf("mode = %q, want %q", cfg.CheckHostname, tc.wantMode)
			}
			if len(cfg.CheckHostnameAllow) != len(tc.wantAllow) {
				t.Fatalf("allow = %v, want %v", cfg.CheckHostnameAllow, tc.wantAllow)
			}
			for i, a := range tc.wantAllow {
				if cfg.CheckHostnameAllow[i] != a {
					t.Fatalf("allow = %v, want %v", cfg.CheckHostnameAllow, tc.wantAllow)
				}
			}
		})
	}
}

// TestLoadConfig_DefaultsSurviveUnmarshal verifies that unmarshalling a user
// file never clobbers defaults for keys the file does not set.
func TestLoadConfig_DefaultsSurviveUnmarshal(t *testing.T) {
	cfg, err := LoadConfig(writeTempConfig(t, "check_hostname = false\n"))
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if cfg.Server.Port != 7654 {
		t.Fatalf("server.port default lost: %d", cfg.Server.Port)
	}
	if cfg.Preference.Mode != "standard" {
		t.Fatalf("preference.mode default lost: %q", cfg.Preference.Mode)
	}
}

func TestLoadConfig_RejectsRemovedFastest(t *testing.T) {
	_, err := LoadConfig(writeTempConfig(t, "preference.mode = \"fastest\"\n"))
	if err == nil {
		t.Fatal("expected error for removed fastest mode")
	}
	if !strings.Contains(err.Error(), `"fastest" was removed`) {
		t.Fatalf("error should mention removal, got: %v", err)
	}
}

// TestLoadConfig_RejectsNonStringCheckHostname pins the rejection of
// non-string check_hostname values: only bool, string, and domain lists were
// ever valid, and bools/lists are normalized, so what remains is garbage.
func TestLoadConfig_RejectsNonStringCheckHostname(t *testing.T) {
	_, err := LoadConfig(writeTempConfig(t, "check_hostname = 123\n"))
	if err == nil {
		t.Fatal("expected error for non-string check_hostname")
	}
	if !strings.Contains(err.Error(), "unsupported value") {
		t.Fatalf("error should say unsupported value, got: %v", err)
	}
}

func TestCheckHostnamePolicy(t *testing.T) {
	off := Config{CheckHostname: "off"}
	if p := off.CheckHostnamePolicy(); p.Enabled {
		t.Fatal("off should disable verification")
	}
	loose := Config{CheckHostname: "loose"}
	if p := loose.CheckHostnamePolicy(); !p.Enabled || p.Strict || len(p.Allowed) != 0 {
		t.Fatalf("loose policy wrong: %+v", p)
	}
	strict := Config{CheckHostname: "strict"}
	if p := strict.CheckHostnamePolicy(); !p.Enabled || !p.Strict {
		t.Fatalf("strict policy wrong: %+v", p)
	}
	allow := Config{CheckHostname: "off", CheckHostnameAllow: []string{"a.com"}}
	if p := allow.CheckHostnamePolicy(); !p.Enabled || len(p.Allowed) != 1 {
		t.Fatalf("allow list should override mode: %+v", p)
	}
}

func TestLoadConfig_ProxyMode(t *testing.T) {
	t.Run("default is pac", func(t *testing.T) {
		cfg, err := LoadConfig(writeTempConfig(t, "[server]\nport = 7654\n"))
		if err != nil {
			t.Fatalf("LoadConfig: %v", err)
		}
		if cfg.Server.ProxyMode != ProxyModePAC {
			t.Fatalf("ProxyMode = %q, want %q", cfg.Server.ProxyMode, ProxyModePAC)
		}
		if cfg.Server.EffectiveProxyMode() != ProxyModePAC {
			t.Fatalf("EffectiveProxyMode = %q, want %q", cfg.Server.EffectiveProxyMode(), ProxyModePAC)
		}
	})

	for _, mode := range []ProxyMode{ProxyModePAC, ProxyModeGlobal, ProxyModeNone} {
		t.Run("valid "+string(mode), func(t *testing.T) {
			cfg, err := LoadConfig(writeTempConfig(t, "[server]\nproxy_mode = \""+string(mode)+"\"\n"))
			if err != nil {
				t.Fatalf("LoadConfig: %v", err)
			}
			if cfg.Server.ProxyMode != mode {
				t.Fatalf("ProxyMode = %q, want %q", cfg.Server.ProxyMode, mode)
			}
		})
	}

	t.Run("invalid proxy_mode rejected", func(t *testing.T) {
		_, err := LoadConfig(writeTempConfig(t, "[server]\nproxy_mode = \"tun\"\n"))
		if err == nil {
			t.Fatal("expected error for invalid proxy_mode")
		}
		if !strings.Contains(err.Error(), "server.proxy_mode") {
			t.Fatalf("unexpected error: %v", err)
		}
	})
}

func TestLoadConfig_Upstream(t *testing.T) {
	t.Run("http upstream with embedded credentials", func(t *testing.T) {
		toml := "[server.upstream]\nurl = \"http://alice:s3cr3t@127.0.0.1:8080\"\n"
		cfg, err := LoadConfig(writeTempConfig(t, toml))
		if err != nil {
			t.Fatalf("LoadConfig: %v", err)
		}
		if !cfg.Server.Upstream.Enabled() {
			t.Fatal("expected upstream enabled")
		}
		scheme, hostPort, user, pass, err := cfg.Server.Upstream.Parsed()
		if err != nil {
			t.Fatalf("Parsed: %v", err)
		}
		if scheme != "http" || hostPort != "127.0.0.1:8080" || user != "alice" || pass != "s3cr3t" {
			t.Fatalf("got (%q, %q, %q, %q)", scheme, hostPort, user, pass)
		}
		redacted := cfg.Server.Upstream.RedactedURL()
		if strings.Contains(redacted, "alice") || strings.Contains(redacted, "s3cr3t") {
			t.Fatalf("RedactedURL leaked credentials: %q", redacted)
		}
		if redacted != "http://***@127.0.0.1:8080" {
			t.Fatalf("RedactedURL = %q, want http://***@127.0.0.1:8080", redacted)
		}
	})

	t.Run("socks5 upstream with explicit scheme and credentials", func(t *testing.T) {
		toml := "[server.upstream]\nurl = \"127.0.0.1:1080\"\nscheme = \"socks5\"\nusername = \"bob\"\npassword = \"hunter2\"\n"
		cfg, err := LoadConfig(writeTempConfig(t, toml))
		if err != nil {
			t.Fatalf("LoadConfig: %v", err)
		}
		scheme, hostPort, user, pass, err := cfg.Server.Upstream.Parsed()
		if err != nil {
			t.Fatalf("Parsed: %v", err)
		}
		if scheme != "socks5" || hostPort != "127.0.0.1:1080" || user != "bob" || pass != "hunter2" {
			t.Fatalf("got (%q, %q, %q, %q)", scheme, hostPort, user, pass)
		}
	})

	t.Run("rejects unsupported scheme", func(t *testing.T) {
		toml := "[server.upstream]\nurl = \"socks4://127.0.0.1:1080\"\n"
		_, err := LoadConfig(writeTempConfig(t, toml))
		if err == nil {
			t.Fatal("expected error for unsupported scheme")
		}
	})

	t.Run("rejects conflicting explicit scheme", func(t *testing.T) {
		toml := "[server.upstream]\nurl = \"http://127.0.0.1:8080\"\nscheme = \"socks5\"\n"
		_, err := LoadConfig(writeTempConfig(t, toml))
		if err == nil {
			t.Fatal("expected error for conflicting scheme")
		}
	})
}

func TestLoadConfig_RulesSectionAndBackwardCompat(t *testing.T) {
	// Existing config.toml without [rules] keeps defaults with zero breaking changes.
	cfgDefault, err := LoadConfig(writeTempConfig(t, "ipv6 = true\n"))
	if err != nil {
		t.Fatalf("LoadConfig without [rules] error = %v", err)
	}
	if cfgDefault.Rules.AutoUpdate {
		t.Fatal("AutoUpdate should default to false")
	}
	if len(cfgDefault.Rules.UpstreamURLs) < 2 {
		t.Fatalf("expected default primary + mirror UpstreamURLs, got %v", cfgDefault.Rules.UpstreamURLs)
	}

	// Config with [rules] parses all fields properly.
	raw := `
[rules]
custom_file = "custom_rules.toml"
cache_file = "/tmp/cache.json"
exclude = ["broken.example.com", "*.skip.local"]
upstream_urls = ["https://primary.example/rules.json", "https://mirror.example/rules.json"]
auto_update = true
`
	cfg, err := LoadConfig(writeTempConfig(t, raw))
	if err != nil {
		t.Fatalf("LoadConfig with [rules] error = %v", err)
	}
	if cfg.Rules.CustomFile != "custom_rules.toml" {
		t.Errorf("CustomFile = %q", cfg.Rules.CustomFile)
	}
	if cfg.Rules.CacheFile != "/tmp/cache.json" {
		t.Errorf("CacheFile = %q", cfg.Rules.CacheFile)
	}
	if !cfg.Rules.AutoUpdate {
		t.Error("AutoUpdate = false, want true")
	}
	if len(cfg.Rules.Exclude) != 2 || cfg.Rules.Exclude[0] != "broken.example.com" {
		t.Errorf("Exclude = %v", cfg.Rules.Exclude)
	}
	if len(cfg.Rules.UpstreamURLs) != 2 || cfg.Rules.UpstreamURLs[1] != "https://mirror.example/rules.json" {
		t.Errorf("UpstreamURLs = %v", cfg.Rules.UpstreamURLs)
	}
}

func TestLoadConfig_RejectsNonHTTPSUpstreamURLs(t *testing.T) {
	cases := []struct {
		name    string
		toml    string
		wantSub string
	}{
		{
			name:    "cleartext http",
			toml:    "[rules]\nupstream_urls = [\"http://example.com/Cealing-Host.json\"]\n",
			wantSub: "must use https scheme",
		},
		{
			name:    "mixed https and http",
			toml:    "[rules]\nupstream_urls = [\"https://ok.example/rules.json\", \"http://bad.example/rules.json\"]\n",
			wantSub: "rules.upstream_urls[1]",
		},
		{
			name:    "ftp scheme",
			toml:    "[rules]\nupstream_urls = [\"ftp://example.com/rules.json\"]\n",
			wantSub: "must use https scheme",
		},
		{
			name:    "missing scheme",
			toml:    "[rules]\nupstream_urls = [\"example.com/rules.json\"]\n",
			wantSub: "must use https scheme",
		},
		{
			name:    "missing host",
			toml:    "[rules]\nupstream_urls = [\"https:///rules.json\"]\n",
			wantSub: "must include a host",
		},
		{
			name:    "port without host",
			toml:    "[rules]\nupstream_urls = [\"https://:443/rules.json\"]\n",
			wantSub: "must include a host",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := LoadConfig(writeTempConfig(t, tc.toml))
			if err == nil {
				t.Fatalf("LoadConfig() succeeded, want error containing %q", tc.wantSub)
			}
			if !strings.Contains(err.Error(), tc.wantSub) {
				t.Fatalf("LoadConfig() error = %q, want substring %q", err.Error(), tc.wantSub)
			}
		})
	}
}

func TestLoadConfig_DoesNotMutatePreparsedDefaults(t *testing.T) {
	origURLs := append([]string(nil), PreparsedDefaultConfig.Rules.UpstreamURLs...)
	origNS := append([]string(nil), PreparsedDefaultConfig.DNS.Nameserver...)
	origBootstrap := append([]string(nil), PreparsedDefaultConfig.DNS.BootstrapDNS...)

	// Loading an invalid upstream_urls or custom DNS slices must not overwrite
	// PreparsedDefaultConfig's backing arrays.
	_, err := LoadConfig(writeTempConfig(t, `
[DNS]
nameserver = ["tls://1.1.1.1"]
bootstrap_dns = ["tls://8.8.8.8"]
[rules]
upstream_urls = ["https://:443/rules.json"]
`))
	if err == nil {
		t.Fatal("expected error for invalid upstream_urls")
	}

	cfg, err := LoadConfig(writeTempConfig(t, "[server]\nport = 7654\n"))
	if err != nil {
		t.Fatalf("subsequent LoadConfig() failed after invalid load: %v", err)
	}
	if len(cfg.Rules.UpstreamURLs) != len(origURLs) || cfg.Rules.UpstreamURLs[0] != origURLs[0] {
		t.Fatalf("Rules.UpstreamURLs = %v, want %v", cfg.Rules.UpstreamURLs, origURLs)
	}
	if len(cfg.DNS.Nameserver) != len(origNS) || cfg.DNS.Nameserver[0] != origNS[0] {
		t.Fatalf("DNS.Nameserver = %v, want %v", cfg.DNS.Nameserver, origNS)
	}
	if len(cfg.DNS.BootstrapDNS) != len(origBootstrap) || cfg.DNS.BootstrapDNS[0] != origBootstrap[0] {
		t.Fatalf("DNS.BootstrapDNS = %v, want %v", cfg.DNS.BootstrapDNS, origBootstrap)
	}
}

func TestDefaultServiceLogPathFor(t *testing.T) {
	homeFn := func() (string, error) { return "/Users/tester", nil }

	t.Run("darwin uses ~/Library/Logs/snirect/snirect.log", func(t *testing.T) {
		got, err := defaultServiceLogPathFor("darwin", homeFn, func(string) string { return "" })
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		want := filepath.Join("/Users/tester", "Library", "Logs", "snirect", "snirect.log")
		if got != want {
			t.Fatalf("got %q, want %q", got, want)
		}
	})

	t.Run("windows uses LOCALAPPDATA when set", func(t *testing.T) {
		got, err := defaultServiceLogPathFor("windows", homeFn, func(k string) string {
			if k == "LOCALAPPDATA" {
				return `C:\Users\tester\AppData\Local`
			}
			return ""
		})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		want := filepath.Join(`C:\Users\tester\AppData\Local`, "snirect", "Logs", "snirect.log")
		if got != want {
			t.Fatalf("got %q, want %q", got, want)
		}
	})

	t.Run("windows falls back to home AppData/Local when LOCALAPPDATA unset", func(t *testing.T) {
		got, err := defaultServiceLogPathFor("windows", homeFn, func(string) string { return "" })
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		want := filepath.Join("/Users/tester", "AppData", "Local", "snirect", "Logs", "snirect.log")
		if got != want {
			t.Fatalf("got %q, want %q", got, want)
		}
	})

	t.Run("linux returns empty path (uses journald)", func(t *testing.T) {
		got, err := defaultServiceLogPathFor("linux", homeFn, func(string) string { return "" })
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if got != "" {
			t.Fatalf("got %q, want empty string", got)
		}
	})
}

func TestResolveLogFile(t *testing.T) {
	appDir := filepath.Join(t.TempDir(), "snirect")
	absPath := filepath.Join(t.TempDir(), "custom.log")

	tests := []struct {
		name   string
		cfg    *Config
		appDir string
		want   string
	}{
		{name: "nil config", cfg: nil, appDir: appDir, want: ""},
		{name: "empty logfile", cfg: &Config{}, appDir: appDir, want: ""},
		{name: "whitespace logfile", cfg: &Config{Log: LogConfig{File: "   "}}, appDir: appDir, want: ""},
		{name: "relative logfile resolved against appDir", cfg: &Config{Log: LogConfig{File: "logs/proxy.log"}}, appDir: appDir, want: filepath.Join(appDir, "logs", "proxy.log")},
		{name: "absolute logfile kept as-is", cfg: &Config{Log: LogConfig{File: absPath}}, appDir: appDir, want: filepath.Clean(absPath)},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := ResolveLogFile(tc.cfg, tc.appDir); got != tc.want {
				t.Fatalf("ResolveLogFile() = %q, want %q", got, tc.want)
			}
		})
	}
}

const legacyDefaultPACFixture = `var domains = {
  "*audiomack.com": 1,
  "*google*": 1,
  "*google.com": 1,
  "*nicovideo.jp": 1,
  "*twitch.tv": 1,
  "android.com": 1,
  "apkmirror.com": 1,
  "archive.org": 1,
  "archiveofourown.org": 1,
  "audiomack.com": 1,
  "bamgrid.com": 1,
  "bbc.com": 1,
  "behance.net": 1,
  "bilibili.tv": 1,
  "blogger.com": 1,
  "cdn-telegram.org": 1,
  "character.ai": 1,
  "claude.ai": 1,
  "co.jp": 1,
  "co.nz": 1,
  "co.uk": 1,
  "com.tw": 1,
  "dailymotion.com": 1,
  "discord.com": 1,
  "discord.gg": 1,
  "discordapp.com": 1,
  "discordapp.net": 1,
  "disneyplus.com": 1,
  "docker.com": 1,
  "dropbox.com": 1,
  "duckduckgo.com": 1,
  "e-hentai.org": 1,
  "ecosia.org": 1,
  "ehgt.org": 1,
  "ehtracker.org": 1,
  "ehwiki.org": 1,
  "etsy.com": 1,
  "exhentai.org": 1,
  "eyny.com": 1,
  "f-droid.org": 1,
  "facebook.com": 1,
  "fanbox.cc": 1,
  "fbcdn.net": 1,
  "fdroid.org": 1,
  "flickr.com": 1,
  "gelbooru.com": 1,
  "ggpht.com": 1,
  "github.com": 1,
  "githubusercontent.com": 1,
  "google.com": 1,
  "googlevideo.com": 1,
  "gravatar.com": 1,
  "greasyfork.org": 1,
  "gstatic.com": 1,
  "hentaiverse.org": 1,
  "huggingface.co": 1,
  "ig.me": 1,
  "imgur.com": 1,
  "instagr.am": 1,
  "instagram.com": 1,
  "itch.io": 1,
  "jsdelivr.net": 1,
  "live.com": 1,
  "lumalabs.ai": 1,
  "mediawiki.org": 1,
  "mega.io": 1,
  "mega.nz": 1,
  "mit.edu": 1,
  "netflix.com": 1,
  "nicovideo.jp": 1,
  "nyaa.si": 1,
  "nyt.com": 1,
  "nytimes.com": 1,
  "ok.ru": 1,
  "okx.com": 1,
  "patreon.com": 1,
  "patreonusercontent.com": 1,
  "pinimg.com": 1,
  "pinterest.com": 1,
  "pixeldrain.com": 1,
  "pixiv.net": 1,
  "pornhub.com": 1,
  "prismic.io": 1,
  "proton.me": 1,
  "pximg.net": 1,
  "quora.com": 1,
  "redd.it": 1,
  "reddit.com": 1,
  "redditmedia.com": 1,
  "redditstatic.com": 1,
  "rfi.fr": 1,
  "rumble.com": 1,
  "rutube.ru": 1,
  "spotify.com": 1,
  "startpage.com": 1,
  "steamcommunity.com": 1,
  "steampowered.com": 1,
  "t.me": 1,
  "telegram.me": 1,
  "telegram.org": 1,
  "telesco.pe": 1,
  "tg.dev": 1,
  "thetvdb.com": 1,
  "tumblr.com": 1,
  "twitch.tv": 1,
  "v2ex.com": 1,
  "vercel.app": 1,
  "vimeo.com": 1,
  "vrchat.com": 1,
  "w.wiki": 1,
  "whatsapp.com": 1,
  "whatsapp.net": 1,
  "wikibooks.org": 1,
  "wikidata.org": 1,
  "wikifunctions.org": 1,
  "wikimedia.org": 1,
  "wikinews.org": 1,
  "wikipedia.org": 1,
  "wikiquote.org": 1,
  "wikisource.org": 1,
  "wikiversity.org": 1,
  "wikivoyage.org": 1,
  "wiktionary.org": 1,
  "xhamster.com": 1,
  "xhamster42.desi": 1,
  "xnxx.com": 1,
  "xvideos.com": 1,
  "yahoo.com": 1,
  "yimg.com": 1,
  "youtu.be": 1,
  "youtube-nocookie.com": 1,
  "youtube.com": 1,
  "ytimg.com": 1,
  "z-lib.help": 1,
  "z-library.sk": 1,
};

var shexps = {
  "*://*.bbc.co.uk/*": 1,
  "*://*.bbci.co.uk/*": 1,
  "*://*.japantimes.co.jp/*": 1,
  "*://search.yahoo.co.jp/*": 1,
  "*://*.cna.com.tw/*": 1,
  "*://media.discordapp.net/*": 1,
  "*://i.pximg.net/*": 1,
  "*://*.pixivsketch.net/*": 1,
  "*://*.githubassets.com/*": 1,
  "*://*.githubusercontent.com/*": 1,
  "*://*.redditstatic.com/*": 1
};

var proxy = "PROXY {{host}}:{{port}};";
var direct = 'DIRECT;';
var hasOwnProperty = Object.hasOwnProperty;

function shExpMatchs(str, shexps) {
    for (shexp in shexps) {
        if (shExpMatch(str, shexp)) return true;
    }
    return false;
}

function FindProxyForURL(url, host) {
    var suffix;
    var pos = host.lastIndexOf('.');
    pos = host.lastIndexOf('.', pos - 1);
    while(1) {
        if (pos <= 0) {
            if (hasOwnProperty.call(domains, host)) return proxy;
            if (shExpMatchs(url, shexps)) return proxy;
            return direct;
        }
        suffix = host.substring(pos + 1);
        if (hasOwnProperty.call(domains, suffix)) return proxy;
        pos = host.lastIndexOf('.', pos - 1);
    }
}`

func TestIsLegacyDefaultPAC(t *testing.T) {
	if !IsLegacyDefaultPAC([]byte(legacyDefaultPACFixture)) {
		t.Fatal("expected exact legacy DefaultPAC to match")
	}
	crlf := strings.ReplaceAll(legacyDefaultPACFixture, "\n", "\r\n") + "\r\n"
	if !IsLegacyDefaultPAC([]byte(crlf)) {
		t.Fatal("expected CRLF legacy DefaultPAC to match")
	}
	modified := legacyDefaultPACFixture + "\n// user edit\n"
	if IsLegacyDefaultPAC([]byte(modified)) {
		t.Fatal("expected user-modified PAC not to match legacy default")
	}
}

func TestEnsureConfig_NoDefaultPACWritten(t *testing.T) {
	SetAppDataDirForTest(t, filepath.Join(t.TempDir(), "snirect"))

	appDir, err := EnsureConfig(false)
	if err != nil {
		t.Fatalf("EnsureConfig(false): %v", err)
	}
	if _, err := os.Stat(filepath.Join(appDir, "config.toml")); err != nil {
		t.Fatalf("expected config.toml to exist: %v", err)
	}
	if _, err := os.Stat(filepath.Join(appDir, LegacyPACFileName)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected no legacy pac file to be created, got err=%v", err)
	}
	if _, err := os.Stat(CustomPACPath(appDir)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected no pac.custom file to be created, got err=%v", err)
	}
}

func TestEnsureConfig_IgnoresUntouchedLegacyPAC(t *testing.T) {
	appDir := filepath.Join(t.TempDir(), "snirect")
	SetAppDataDirForTest(t, appDir)
	if err := os.MkdirAll(appDir, 0700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	legacyPath := filepath.Join(appDir, LegacyPACFileName)
	if err := os.WriteFile(legacyPath, []byte(legacyDefaultPACFixture), 0644); err != nil {
		t.Fatalf("write legacy pac: %v", err)
	}

	if _, err := EnsureConfig(false); err != nil {
		t.Fatalf("EnsureConfig(false): %v", err)
	}
	if _, err := os.Stat(CustomPACPath(appDir)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("untouched legacy pac must not be migrated to pac.custom, err=%v", err)
	}
}

func TestEnsureConfig_MigratesUserModifiedLegacyPAC(t *testing.T) {
	appDir := filepath.Join(t.TempDir(), "snirect")
	SetAppDataDirForTest(t, appDir)
	if err := os.MkdirAll(appDir, 0700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	legacyPath := filepath.Join(appDir, LegacyPACFileName)
	customContent := `function FindProxyForURL(url, host) { return "PROXY {{host}}:{{port}}"; }`
	if err := os.WriteFile(legacyPath, []byte(customContent), 0644); err != nil {
		t.Fatalf("write legacy pac: %v", err)
	}

	if _, err := EnsureConfig(false); err != nil {
		t.Fatalf("EnsureConfig(false): %v", err)
	}

	migrated, err := os.ReadFile(CustomPACPath(appDir))
	if err != nil {
		t.Fatalf("expected migrated pac.custom to exist: %v", err)
	}
	if string(migrated) != customContent {
		t.Fatalf("migrated content = %q, want %q", string(migrated), customContent)
	}
	if _, err := os.Stat(legacyPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected legacy pac to be moved to pac.custom, err=%v", err)
	}

	// EnsureConfig(true) (config reset) must preserve pac.custom.
	if _, err := EnsureConfig(true); err != nil {
		t.Fatalf("EnsureConfig(true): %v", err)
	}
	afterReset, err := os.ReadFile(CustomPACPath(appDir))
	if err != nil || string(afterReset) != customContent {
		t.Fatalf("EnsureConfig(true) should preserve pac.custom, got %q (err=%v)", string(afterReset), err)
	}
}

func TestLoadConfig_StrictValidation(t *testing.T) {
	t.Run("server.port range", func(t *testing.T) {
		for _, valid := range []string{"[server]\nport = 1\n", "[server]\nport = 7654\n", "[server]\nport = 65535\n"} {
			if _, err := LoadConfig(writeTempConfig(t, valid)); err != nil {
				t.Fatalf("expected valid port config %q to succeed, got %v", valid, err)
			}
		}
		for _, invalid := range []string{"[server]\nport = 0\n", "[server]\nport = -1\n", "[server]\nport = 65536\n"} {
			_, err := LoadConfig(writeTempConfig(t, invalid))
			if err == nil {
				t.Fatalf("expected error for invalid port config %q", invalid)
			}
			if !strings.Contains(err.Error(), "server.port") {
				t.Fatalf("error %q should mention server.port", err.Error())
			}
		}
	})

	t.Run("ca_install values", func(t *testing.T) {
		for _, valid := range []string{`ca_install = ""`, `ca_install = "auto"`, `ca_install = "always"`, `ca_install = "never"`} {
			if _, err := LoadConfig(writeTempConfig(t, valid+"\n")); err != nil {
				t.Fatalf("expected valid ca_install %q to succeed, got %v", valid, err)
			}
		}
		for _, invalid := range []string{`ca_install = "true"`, `ca_install = "manual"`, `ca_install = "AUTO"`} {
			_, err := LoadConfig(writeTempConfig(t, invalid+"\n"))
			if err == nil {
				t.Fatalf("expected error for invalid %q", invalid)
			}
			if !strings.Contains(err.Error(), "ca_install") {
				t.Fatalf("error %q should mention ca_install", err.Error())
			}
		}
	})

	t.Run("log.loglevel case-insensitive values", func(t *testing.T) {
		for _, valid := range []string{"", "debug", "DEBUG", "info", "INFO", "warn", "Warn", "error", "ERROR"} {
			toml := "[log]\nloglevel = \"" + valid + "\"\n"
			if _, err := LoadConfig(writeTempConfig(t, toml)); err != nil {
				t.Fatalf("expected valid loglevel %q to succeed, got %v", valid, err)
			}
		}
		for _, invalid := range []string{"trace", "verbose", "warning", "fatal"} {
			toml := "[log]\nloglevel = \"" + invalid + "\"\n"
			_, err := LoadConfig(writeTempConfig(t, toml))
			if err == nil {
				t.Fatalf("expected error for invalid loglevel %q", invalid)
			}
			if !strings.Contains(err.Error(), "log.loglevel") {
				t.Fatalf("error %q should mention log.loglevel", err.Error())
			}
		}
	})

	t.Run("timeout.dial and timeout.dns non-negative", func(t *testing.T) {
		if _, err := LoadConfig(writeTempConfig(t, "[timeout]\ndial = 0\ndns = 0\n")); err != nil {
			t.Fatalf("expected zero timeouts to be accepted, got %v", err)
		}
		if _, err := LoadConfig(writeTempConfig(t, "[timeout]\ndial = 15\ndns = 3\n")); err != nil {
			t.Fatalf("expected positive timeouts to be accepted, got %v", err)
		}
		if _, err := LoadConfig(writeTempConfig(t, "[timeout]\ndial = -1\n")); err == nil || !strings.Contains(err.Error(), "timeout.dial") {
			t.Fatalf("expected timeout.dial error for negative value, got %v", err)
		}
		if _, err := LoadConfig(writeTempConfig(t, "[timeout]\ndns = -5\n")); err == nil || !strings.Contains(err.Error(), "timeout.dns") {
			t.Fatalf("expected timeout.dns error for negative value, got %v", err)
		}
	})
}

func TestResetConfig_CustomPathPreservesDefaultAndCustomPAC(t *testing.T) {
	tmp := t.TempDir()
	defaultDir := filepath.Join(tmp, "snirect")
	SetAppDataDirForTest(t, defaultDir)
	if err := os.MkdirAll(defaultDir, 0o700); err != nil {
		t.Fatalf("mkdir defaultDir: %v", err)
	}
	defaultCfgPath := filepath.Join(defaultDir, "config.toml")
	defaultContent := "[server]\nport = 11111\n"
	if err := os.WriteFile(defaultCfgPath, []byte(defaultContent), 0o600); err != nil {
		t.Fatalf("write default config: %v", err)
	}

	customDir := filepath.Join(tmp, "nested", "custom")
	customCfgPath := filepath.Join(customDir, "custom.toml")
	if err := os.MkdirAll(customDir, 0o700); err != nil {
		t.Fatalf("mkdir customDir: %v", err)
	}
	customPACPath := CustomPACPath(customDir)
	pacContent := `function FindProxyForURL(url, host) { return "DIRECT"; }`
	if err := os.WriteFile(customPACPath, []byte(pacContent), 0o600); err != nil {
		t.Fatalf("write custom pac: %v", err)
	}
	if err := os.WriteFile(customCfgPath, []byte("[server]\nport = 22222\n"), 0o600); err != nil {
		t.Fatalf("write custom config: %v", err)
	}

	gotPath, err := ResetConfig(customCfgPath)
	if err != nil {
		t.Fatalf("ResetConfig(custom): %v", err)
	}
	if gotPath != customCfgPath {
		t.Fatalf("ResetConfig path = %q, want %q", gotPath, customCfgPath)
	}

	resetData, err := os.ReadFile(customCfgPath)
	if err != nil {
		t.Fatalf("read reset custom config: %v", err)
	}
	if string(resetData) != SampleConfigTOML {
		t.Fatalf("custom config was not reset to SampleConfigTOML")
	}

	defaultAfter, err := os.ReadFile(defaultCfgPath)
	if err != nil {
		t.Fatalf("read default config: %v", err)
	}
	if string(defaultAfter) != defaultContent {
		t.Fatalf("default config.toml was modified: got %q, want %q", string(defaultAfter), defaultContent)
	}

	pacAfter, err := os.ReadFile(customPACPath)
	if err != nil || string(pacAfter) != pacContent {
		t.Fatalf("pac.custom was not preserved: got %q (err=%v)", string(pacAfter), err)
	}
}

func TestLoadConfig_DoesNotMutateDefaultConfig(t *testing.T) {
	origUpstreamURLs := append([]string(nil), PreparsedDefaultConfig.Rules.UpstreamURLs...)
	origNameservers := append([]string(nil), PreparsedDefaultConfig.DNS.Nameserver...)
	origBootstrap := append([]string(nil), PreparsedDefaultConfig.DNS.BootstrapDNS...)

	_, err := LoadConfig(writeTempConfig(t, "[DNS]\nnameserver = [\"tls://1.1.1.1\"]\nbootstrap_dns = [\"1.1.1.1\"]\n[rules]\nupstream_urls = [\"https://:443/rules.json\"]\n"))
	if err == nil {
		t.Fatal("expected invalid upstream_urls to fail validation")
	}

	if strings.Join(PreparsedDefaultConfig.Rules.UpstreamURLs, ",") != strings.Join(origUpstreamURLs, ",") {
		t.Fatalf("PreparsedDefaultConfig.Rules.UpstreamURLs mutated: got %v, want %v", PreparsedDefaultConfig.Rules.UpstreamURLs, origUpstreamURLs)
	}
	if strings.Join(PreparsedDefaultConfig.DNS.Nameserver, ",") != strings.Join(origNameservers, ",") {
		t.Fatalf("PreparsedDefaultConfig.DNS.Nameserver mutated: got %v, want %v", PreparsedDefaultConfig.DNS.Nameserver, origNameservers)
	}
	if strings.Join(PreparsedDefaultConfig.DNS.BootstrapDNS, ",") != strings.Join(origBootstrap, ",") {
		t.Fatalf("PreparsedDefaultConfig.DNS.BootstrapDNS mutated: got %v, want %v", PreparsedDefaultConfig.DNS.BootstrapDNS, origBootstrap)
	}

	cfg, err := LoadConfig(writeTempConfig(t, "[server]\nport = 7654\n"))
	if err != nil {
		t.Fatalf("subsequent LoadConfig failed after invalid load: %v", err)
	}
	if strings.Join(cfg.Rules.UpstreamURLs, ",") != strings.Join(origUpstreamURLs, ",") {
		t.Fatalf("subsequent cfg.Rules.UpstreamURLs = %v, want %v", cfg.Rules.UpstreamURLs, origUpstreamURLs)

	}
}

func TestSetAppDataDirForTest_OverridesAndRestores(t *testing.T) {
	origDir, origErr := GetAppDataDir()

	outerDir := filepath.Join(t.TempDir(), "outer")
	innerDir := filepath.Join(t.TempDir(), "inner")

	t.Run("overrides and restores nested subtests", func(t *testing.T) {
		SetAppDataDirForTest(t, outerDir)

		got, err := GetAppDataDir()
		if err != nil {
			t.Fatalf("GetAppDataDir() in outer subtest: %v", err)
		}
		if got != outerDir {
			t.Fatalf("GetAppDataDir() = %q, want %q", got, outerDir)
		}

		t.Run("inner override", func(t *testing.T) {
			SetAppDataDirForTest(t, innerDir)

			gotInner, err := GetAppDataDir()
			if err != nil {
				t.Fatalf("GetAppDataDir() in inner subtest: %v", err)
			}
			if gotInner != innerDir {
				t.Fatalf("GetAppDataDir() = %q, want %q", gotInner, innerDir)
			}
		})

		gotAfterInner, err := GetAppDataDir()
		if err != nil {
			t.Fatalf("GetAppDataDir() after inner cleanup: %v", err)
		}
		if gotAfterInner != outerDir {
			t.Fatalf("GetAppDataDir() after inner cleanup = %q, want %q", gotAfterInner, outerDir)
		}
	})

	gotAfterOuter, errAfterOuter := GetAppDataDir()
	if (errAfterOuter != nil) != (origErr != nil) {
		t.Fatalf("GetAppDataDir() error after cleanup = %v, want error parity with %v", errAfterOuter, origErr)
	}
	if origErr == nil && gotAfterOuter != origDir {
		t.Fatalf("GetAppDataDir() after cleanup = %q, want %q", gotAfterOuter, origDir)
	}
}

func TestGetAppDataDir_UsesUserConfigDirHookAndRaceSafe(t *testing.T) {
	appDataDirMu.Lock()
	origUserConfigDir := userConfigDirFn
	appDataDirMu.Unlock()
	t.Cleanup(func() {
		appDataDirMu.Lock()
		userConfigDirFn = origUserConfigDir
		appDataDirMu.Unlock()
	})

	fakeBase := t.TempDir()
	appDataDirMu.Lock()
	userConfigDirFn = func() (string, error) { return fakeBase, nil }
	appDataDirMu.Unlock()

	want := filepath.Join(fakeBase, "snirect")
	got, err := GetAppDataDir()
	if err != nil {
		t.Fatalf("GetAppDataDir(): %v", err)
	}
	if got != want {
		t.Fatalf("GetAppDataDir() = %q, want %q", got, want)
	}

	// Verify error propagation when userConfigDirFn fails.
	wantErr := errors.New("boom")
	appDataDirMu.Lock()
	userConfigDirFn = func() (string, error) { return "", wantErr }
	appDataDirMu.Unlock()

	if _, err := GetAppDataDir(); !errors.Is(err, wantErr) {
		t.Fatalf("GetAppDataDir() err = %v, want %v", err, wantErr)
	}

	// Verify concurrent reads under SetAppDataDirForTest do not race.
	overrideDir := t.TempDir()
	SetAppDataDirForTest(t, overrideDir)

	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 20 {
				dir, err := GetAppDataDir()
				if err != nil || dir != overrideDir {
					t.Errorf("concurrent GetAppDataDir() = (%q, %v), want (%q, nil)", dir, err, overrideDir)
					return
				}
			}
		}()
	}
	wg.Wait()
}
