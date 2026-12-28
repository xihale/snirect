package sysproxy

import (
	"reflect"
	"testing"
)

func TestIsLoopbackHost(t *testing.T) {
	tests := []struct {
		host string
		want bool
	}{
		{"127.0.0.1", true},
		{"'127.0.0.1'", true},
		{"localhost", true},
		{"::1", true},
		{"127.0.0.2", true},
		{"proxy.corp.example", false},
		{"10.0.0.1", false},
		{"", false},
		{"''", false},
	}
	for _, tc := range tests {
		if got := IsLoopbackHost(tc.host); got != tc.want {
			t.Errorf("IsLoopbackHost(%q) = %v, want %v", tc.host, got, tc.want)
		}
	}
}

func TestIsSnirectGlobalProxyAddr(t *testing.T) {
	tests := []struct {
		raw  string
		want bool
	}{
		{"127.0.0.1:7654", true},
		{"http://127.0.0.1:7654", true},
		{"http=127.0.0.1:7654;https=127.0.0.1:7654", true},
		{"[::1]:7654", true},
		{"localhost:8080", true},
		{"proxy.corp.example:8080", false},
		{"http=127.0.0.1:7654;https=proxy.corp.example:8080", false},
		{"127.0.0.1", false},
		{"", false},
	}
	for _, tc := range tests {
		if got := IsSnirectGlobalProxyAddr(tc.raw); got != tc.want {
			t.Errorf("IsSnirectGlobalProxyAddr(%q) = %v, want %v", tc.raw, got, tc.want)
		}
	}
}

func TestStatusParsers_GlobalAndPAC(t *testing.T) {
	t.Run("GNOME mode", func(t *testing.T) {
		if ParseGnomeProxyMode("'auto'\n") == ProxyModeNone {
			t.Fatal("expected GNOME auto active")
		}
		if ParseGnomeProxyMode("'manual'\n") == ProxyModeNone {
			t.Fatal("expected GNOME manual active")
		}
		if ParseGnomeProxyMode("'none'\n") != ProxyModeNone {
			t.Fatal("expected GNOME none inactive")
		}
	})

	t.Run("KDE ProxyType", func(t *testing.T) {
		if ParseKDEProxyMode("2\n") == ProxyModeNone {
			t.Fatal("expected KDE ProxyType 2 active")
		}
		if ParseKDEProxyMode("1\n") == ProxyModeNone {
			t.Fatal("expected KDE ProxyType 1 active")
		}
		if ParseKDEProxyMode("0\n") != ProxyModeNone {
			t.Fatal("expected KDE ProxyType 0 inactive")
		}
	})

	t.Run("macOS webproxy", func(t *testing.T) {
		enabled := "Enabled: Yes\nServer: 127.0.0.1\nPort: 7654\nAuthenticated Proxy Enabled: 0\n"
		if !IsMacOSGlobalProxyEnabled(enabled) {
			t.Fatal("expected macOS global proxy enabled")
		}
		disabled := "Enabled: No\nServer: 127.0.0.1\nPort: 7654\n"
		if IsMacOSGlobalProxyEnabled(disabled) {
			t.Fatal("expected macOS global proxy disabled")
		}
		corp := "Enabled: Yes\nServer: proxy.corp.example\nPort: 8080\n"
		if IsMacOSGlobalProxyEnabled(corp) {
			t.Fatal("expected non-loopback macOS global proxy to return false")
		}
	})

	t.Run("Windows registry query output", func(t *testing.T) {
		enableOn := "\r\nHKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings\r\n    ProxyEnable    REG_DWORD    0x1\r\n"
		enableOff := "\r\nHKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings\r\n    ProxyEnable    REG_DWORD    0x0\r\n"
		serverSet := "\r\nHKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings\r\n    ProxyServer    REG_SZ    127.0.0.1:7654\r\n"
		if !IsWindowsGlobalProxyEnabled(enableOn, serverSet) {
			t.Fatal("expected Windows global proxy enabled")
		}
		if IsWindowsGlobalProxyEnabled(enableOff, serverSet) {
			t.Fatal("expected Windows global proxy disabled when ProxyEnable=0x0")
		}
		if IsWindowsGlobalProxyEnabled(enableOn, "") {
			t.Fatal("expected Windows global proxy disabled when ProxyServer missing")
		}
	})
}

func TestParseProxyModes_AllPlatforms(t *testing.T) {
	t.Run("GNOME", func(t *testing.T) {
		if got := ParseGnomeProxyMode("'auto'\n"); got != ProxyModePAC {
			t.Fatalf("ParseGnomeProxyMode(auto) = %q, want %q", got, ProxyModePAC)
		}
		if got := ParseGnomeProxyMode("'manual'\n"); got != ProxyModeGlobal {
			t.Fatalf("ParseGnomeProxyMode(manual) = %q, want %q", got, ProxyModeGlobal)
		}
		if got := ParseGnomeProxyMode("'none'\n"); got != ProxyModeNone {
			t.Fatalf("ParseGnomeProxyMode(none) = %q, want %q", got, ProxyModeNone)
		}
	})

	t.Run("KDE", func(t *testing.T) {
		if got := ParseKDEProxyMode("2\n"); got != ProxyModePAC {
			t.Fatalf("ParseKDEProxyMode(2) = %q, want %q", got, ProxyModePAC)
		}
		if got := ParseKDEProxyMode("1\n"); got != ProxyModeGlobal {
			t.Fatalf("ParseKDEProxyMode(1) = %q, want %q", got, ProxyModeGlobal)
		}
		if got := ParseKDEProxyMode("0\n"); got != ProxyModeNone {
			t.Fatalf("ParseKDEProxyMode(0) = %q, want %q", got, ProxyModeNone)
		}
	})

	t.Run("macOS", func(t *testing.T) {
		pacOn := "URL: http://127.0.0.1:7654/pac/?t=1\nEnabled: Yes\n"
		pacOff := "URL: http://127.0.0.1:7654/pac/?t=1\nEnabled: No\n"
		webOn := "Enabled: Yes\nServer: 127.0.0.1\nPort: 7654\n"
		webOff := "Enabled: No\nServer: 127.0.0.1\nPort: 7654\n"

		if got := ParseMacOSProxyMode(pacOn, webOff, webOff); got != ProxyModePAC {
			t.Fatalf("ParseMacOSProxyMode(pac) = %q, want %q", got, ProxyModePAC)
		}
		if got := ParseMacOSProxyMode(pacOff, webOn, webOff); got != ProxyModeGlobal {
			t.Fatalf("ParseMacOSProxyMode(global http) = %q, want %q", got, ProxyModeGlobal)
		}
		if got := ParseMacOSProxyMode(pacOff, webOff, webOn); got != ProxyModeGlobal {
			t.Fatalf("ParseMacOSProxyMode(global https) = %q, want %q", got, ProxyModeGlobal)
		}
		if got := ParseMacOSProxyMode(pacOff, webOff, webOff); got != ProxyModeNone {
			t.Fatalf("ParseMacOSProxyMode(none) = %q, want %q", got, ProxyModeNone)
		}
	})

	t.Run("Windows", func(t *testing.T) {
		autoOn := "\r\nHKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings\r\n    AutoConfigURL    REG_SZ    http://127.0.0.1:7654/pac/?t=1\r\n"
		enableOn := "\r\nHKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings\r\n    ProxyEnable    REG_DWORD    0x1\r\n"
		enableOff := "\r\nHKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings\r\n    ProxyEnable    REG_DWORD    0x0\r\n"
		serverSet := "\r\nHKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings\r\n    ProxyServer    REG_SZ    127.0.0.1:7654\r\n"

		if got := ParseWindowsProxyMode(autoOn, enableOff, ""); got != ProxyModePAC {
			t.Fatalf("ParseWindowsProxyMode(pac) = %q, want %q", got, ProxyModePAC)
		}
		if got := ParseWindowsProxyMode("", enableOn, serverSet); got != ProxyModeGlobal {
			t.Fatalf("ParseWindowsProxyMode(global) = %q, want %q", got, ProxyModeGlobal)
		}
		if got := ParseWindowsProxyMode("", enableOff, serverSet); got != ProxyModeNone {
			t.Fatalf("ParseWindowsProxyMode(none) = %q, want %q", got, ProxyModeNone)
		}
	})
}

func TestGlobalProxyCommandGeneration(t *testing.T) {
	t.Run("GNOME set and clear", func(t *testing.T) {
		wantSet := [][]string{
			{"gsettings", "set", "org.gnome.system.proxy", "mode", "manual"},
			{"gsettings", "set", "org.gnome.system.proxy.http", "host", "127.0.0.1"},
			{"gsettings", "set", "org.gnome.system.proxy.http", "port", "7654"},
			{"gsettings", "set", "org.gnome.system.proxy.https", "host", "127.0.0.1"},
			{"gsettings", "set", "org.gnome.system.proxy.https", "port", "7654"},
		}
		if got := gnomeGlobalSetCommands("127.0.0.1", 7654); !reflect.DeepEqual(got, wantSet) {
			t.Fatalf("gnomeGlobalSetCommands = %#v, want %#v", got, wantSet)
		}

		wantClear := [][]string{
			{"gsettings", "set", "org.gnome.system.proxy", "mode", "none"},
			{"gsettings", "set", "org.gnome.system.proxy.http", "host", ""},
			{"gsettings", "set", "org.gnome.system.proxy.http", "port", "0"},
			{"gsettings", "set", "org.gnome.system.proxy.https", "host", ""},
			{"gsettings", "set", "org.gnome.system.proxy.https", "port", "0"},
		}
		if got := gnomeGlobalClearCommands(); !reflect.DeepEqual(got, wantClear) {
			t.Fatalf("gnomeGlobalClearCommands = %#v, want %#v", got, wantClear)
		}
	})

	t.Run("KDE set and clear", func(t *testing.T) {
		wantSet := [][]string{
			{"kwriteconfig6", "--file", "kioslaverc", "--group", "Proxy Settings", "--key", "ProxyType", "1"},
			{"kwriteconfig6", "--file", "kioslaverc", "--group", "Proxy Settings", "--key", "httpProxy", "http://127.0.0.1:7654"},
			{"kwriteconfig6", "--file", "kioslaverc", "--group", "Proxy Settings", "--key", "httpsProxy", "http://127.0.0.1:7654"},
		}
		if got := kdeGlobalSetCommands("kwriteconfig6", "127.0.0.1", 7654); !reflect.DeepEqual(got, wantSet) {
			t.Fatalf("kdeGlobalSetCommands = %#v, want %#v", got, wantSet)
		}

		wantClear := [][]string{
			{"kwriteconfig6", "--file", "kioslaverc", "--group", "Proxy Settings", "--key", "ProxyType", "0"},
			{"kwriteconfig6", "--file", "kioslaverc", "--group", "Proxy Settings", "--key", "httpProxy", ""},
			{"kwriteconfig6", "--file", "kioslaverc", "--group", "Proxy Settings", "--key", "httpsProxy", ""},
		}
		if got := kdeGlobalClearCommands("kwriteconfig6"); !reflect.DeepEqual(got, wantClear) {
			t.Fatalf("kdeGlobalClearCommands = %#v, want %#v", got, wantClear)
		}
	})

	t.Run("macOS set and clear", func(t *testing.T) {
		wantSet := [][]string{
			{"networksetup", "-setwebproxy", "Wi-Fi", "127.0.0.1", "7654"},
			{"networksetup", "-setsecurewebproxy", "Wi-Fi", "127.0.0.1", "7654"},
			{"networksetup", "-setwebproxystate", "Wi-Fi", "on"},
			{"networksetup", "-setsecurewebproxystate", "Wi-Fi", "on"},
		}
		if got := macOSGlobalSetCommands("Wi-Fi", "127.0.0.1", 7654); !reflect.DeepEqual(got, wantSet) {
			t.Fatalf("macOSGlobalSetCommands = %#v, want %#v", got, wantSet)
		}

		wantClearBoth := [][]string{
			{"networksetup", "-setwebproxystate", "Wi-Fi", "off"},
			{"networksetup", "-setsecurewebproxystate", "Wi-Fi", "off"},
		}
		if got := macOSGlobalClearCommands("Wi-Fi", true, true); !reflect.DeepEqual(got, wantClearBoth) {
			t.Fatalf("macOSGlobalClearCommands = %#v, want %#v", got, wantClearBoth)
		}
		if got := macOSGlobalClearCommands("Wi-Fi", false, false); len(got) != 0 {
			t.Fatalf("macOSGlobalClearCommands(false, false) = %#v, want empty", got)
		}
	})
}
