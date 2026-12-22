package sysproxy

import (
	"errors"
	"testing"
)

func TestWindowsRegistryKeyParity(t *testing.T) {
	const wantSubkey = `Software\Microsoft\Windows\CurrentVersion\Internet Settings`
	const wantRegPath = `HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings`

	if WindowsInternetSettingsSubkey != wantSubkey {
		t.Fatalf("WindowsInternetSettingsSubkey = %q, want %q", WindowsInternetSettingsSubkey, wantSubkey)
	}
	if WindowsInternetSettingsRegPath != wantRegPath {
		t.Fatalf("WindowsInternetSettingsRegPath = %q, want %q", WindowsInternetSettingsRegPath, wantRegPath)
	}
	if WindowsInternetSettingsRegPath != `HKCU\`+WindowsInternetSettingsSubkey {
		t.Fatalf("registry path mismatch: %q != HKCU\\%s", WindowsInternetSettingsRegPath, WindowsInternetSettingsSubkey)
	}
}

func TestIsSnirectPACURL(t *testing.T) {
	tests := []struct {
		name string
		url  string
		want bool
	}{
		{
			name: "snirect PAC with timestamp query",
			url:  "http://127.0.0.1:7654/pac/?t=1700000000",
			want: true,
		},
		{
			name: "snirect PAC without query",
			url:  "http://127.0.0.1:8080/pac/",
			want: true,
		},
		{
			name: "snirect PAC with surrounding spaces",
			url:  "  http://127.0.0.1:1080/pac/?t=1  ",
			want: true,
		},
		{
			name: "corporate PAC URL",
			url:  "http://proxy.corp.example:8080/pac/corp.pac",
			want: false,
		},
		{
			name: "local non-PAC URL",
			url:  "http://127.0.0.1:7654/proxy.pac",
			want: false,
		},
		{
			name: "missing port",
			url:  "http://127.0.0.1/pac/",
			want: false,
		},
		{
			name: "https scheme",
			url:  "https://127.0.0.1:7654/pac/",
			want: false,
		},
		{
			name: "userinfo spoofing",
			url:  "http://127.0.0.1:7654@evil.example/pac/",
			want: false,
		},
		{
			name: "empty string",
			url:  "",
			want: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := IsSnirectPACURL(tc.url); got != tc.want {
				t.Fatalf("IsSnirectPACURL(%q) = %v, want %v", tc.url, got, tc.want)
			}
		})
	}
}

func TestIsMacOSAutoProxyEnabled(t *testing.T) {
	tests := []struct {
		name   string
		output string
		want   bool
	}{
		{
			name: "enabled snirect PAC",
			output: "URL: http://127.0.0.1:7654/pac/?t=1700000000\n" +
				"Enabled: Yes\n",
			want: true,
		},
		{
			name: "disabled snirect PAC with stale URL",
			output: "URL: http://127.0.0.1:7654/pac/?t=1700000000\n" +
				"Enabled: No\n",
			want: false,
		},
		{
			name: "enabled external corporate PAC",
			output: "URL: http://proxy.corp.example/wpad.dat\n" +
				"Enabled: Yes\n",
			want: false,
		},
		{
			name: "enabled null URL",
			output: "URL: (null)\n" +
				"Enabled: Yes\n",
			want: false,
		},
		{
			name:   "empty output",
			output: "",
			want:   false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := IsMacOSAutoProxyEnabled(tc.output); got != tc.want {
				t.Fatalf("IsMacOSAutoProxyEnabled(%q) = %v, want %v", tc.output, got, tc.want)
			}
		})
	}
}

func TestFindKDETools(t *testing.T) {
	makeLookPath := func(present ...string) func(string) (string, error) {
		set := make(map[string]bool, len(present))
		for _, p := range present {
			set[p] = true
		}
		return func(name string) (string, error) {
			if set[name] {
				return "/usr/bin/" + name, nil
			}
			return "", errors.New("not found")
		}
	}

	t.Run("prefers Plasma 6 when both 6 and 5 exist", func(t *testing.T) {
		lp := makeLookPath("kwriteconfig5", "kwriteconfig6", "kreadconfig5", "kreadconfig6")
		if got, ok := FindKWriteConfig(lp); !ok || got != "kwriteconfig6" {
			t.Fatalf("FindKWriteConfig = (%q, %v), want (kwriteconfig6, true)", got, ok)
		}
		if got, ok := FindKReadConfig(lp); !ok || got != "kreadconfig6" {
			t.Fatalf("FindKReadConfig = (%q, %v), want (kreadconfig6, true)", got, ok)
		}
	})

	t.Run("selects Plasma 6 when only 6 exists", func(t *testing.T) {
		lp := makeLookPath("kwriteconfig6", "kreadconfig6")
		if got, ok := FindKWriteConfig(lp); !ok || got != "kwriteconfig6" {
			t.Fatalf("FindKWriteConfig = (%q, %v), want (kwriteconfig6, true)", got, ok)
		}
		if got, ok := FindKReadConfig(lp); !ok || got != "kreadconfig6" {
			t.Fatalf("FindKReadConfig = (%q, %v), want (kreadconfig6, true)", got, ok)
		}
	})

	t.Run("falls back to Plasma 5 when only 5 exists", func(t *testing.T) {
		lp := makeLookPath("kwriteconfig5", "kreadconfig5")
		if got, ok := FindKWriteConfig(lp); !ok || got != "kwriteconfig5" {
			t.Fatalf("FindKWriteConfig = (%q, %v), want (kwriteconfig5, true)", got, ok)
		}
		if got, ok := FindKReadConfig(lp); !ok || got != "kreadconfig5" {
			t.Fatalf("FindKReadConfig = (%q, %v), want (kreadconfig5, true)", got, ok)
		}
	})

	t.Run("returns false when neither exists", func(t *testing.T) {
		lp := makeLookPath()
		if got, ok := FindKWriteConfig(lp); ok || got != "" {
			t.Fatalf("FindKWriteConfig = (%q, %v), want (\"\", false)", got, ok)
		}
		if got, ok := FindKReadConfig(lp); ok || got != "" {
			t.Fatalf("FindKReadConfig = (%q, %v), want (\"\", false)", got, ok)
		}
	})
}
