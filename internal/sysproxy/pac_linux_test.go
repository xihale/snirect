//go:build linux

package sysproxy

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLinuxPAC_UnsupportedDesktop(t *testing.T) {
	t.Setenv("XDG_CURRENT_DESKTOP", "")
	t.Setenv("DESKTOP_SESSION", "")

	err := SetPAC("http://127.0.0.1:7654/pac/?t=1")
	if err == nil {
		t.Fatal("SetPAC must fail when desktop environment is unset")
	}
	if !strings.Contains(err.Error(), "snirect proxy env") {
		t.Fatalf("SetPAC error %q should mention `snirect proxy env`", err.Error())
	}

	if err := ClearPAC(); err == nil {
		t.Fatal("ClearPAC must fail when desktop environment is unset")
	}
}

func TestLinuxPAC_MissingTools(t *testing.T) {
	emptyBin := t.TempDir()
	t.Setenv("PATH", emptyBin)

	for _, de := range []string{"GNOME", "KDE"} {
		t.Run(de, func(t *testing.T) {
			t.Setenv("XDG_CURRENT_DESKTOP", de)
			t.Setenv("DESKTOP_SESSION", "")

			err := SetPAC("http://127.0.0.1:7654/pac/?t=1")
			if err == nil {
				t.Fatalf("SetPAC must fail on %s when tools are missing", de)
			}
			if !strings.Contains(err.Error(), "snirect proxy env") {
				t.Fatalf("SetPAC error %q should mention `snirect proxy env`", err.Error())
			}

			if err := ClearPAC(); err == nil {
				t.Fatalf("ClearPAC must fail on %s when tools are missing", de)
			}
		})
	}
}

func TestLinuxKDE_Plasma6AndPlasma5_SetStatusClear(t *testing.T) {
	for _, tc := range []struct {
		name     string
		writeBin string
		readBin  string
	}{
		{name: "Plasma6", writeBin: "kwriteconfig6", readBin: "kreadconfig6"},
		{name: "Plasma5", writeBin: "kwriteconfig5", readBin: "kreadconfig5"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			binDir := t.TempDir()
			stateFile := filepath.Join(t.TempDir(), "proxy_type")

			writeScript := "#!/bin/sh\n" +
				"while [ $# -gt 0 ]; do\n" +
				"  if [ \"$1\" = \"--key\" ] && [ \"$2\" = \"ProxyType\" ]; then\n" +
				"    echo \"$3\" > " + stateFile + "\n" +
				"  fi\n" +
				"  shift\n" +
				"done\n"
			readScript := "#!/bin/sh\n" +
				"if [ -f " + stateFile + " ]; then\n" +
				"  IFS= read -r val < " + stateFile + "\n" +
				"  printf '%s\\n' \"$val\"\n" +
				"fi\n"

			if err := os.WriteFile(filepath.Join(binDir, tc.writeBin), []byte(writeScript), 0o755); err != nil {
				t.Fatalf("write fake %s: %v", tc.writeBin, err)
			}
			if err := os.WriteFile(filepath.Join(binDir, tc.readBin), []byte(readScript), 0o755); err != nil {
				t.Fatalf("write fake %s: %v", tc.readBin, err)
			}

			t.Setenv("XDG_CURRENT_DESKTOP", "KDE")
			t.Setenv("DESKTOP_SESSION", "plasma")
			t.Setenv("PATH", binDir)

			if SystemProxyStatus().Enabled {
				t.Fatal("expected proxy disabled initially")
			}
			if err := SetPAC("http://127.0.0.1:7654/pac/?t=1"); err != nil {
				t.Fatalf("SetPAC failed: %v", err)
			}
			if !SystemProxyStatus().Enabled {
				t.Fatal("expected proxy enabled after SetPAC")
			}
			if st := SystemProxyStatus(); !st.Enabled || st.Mode != ProxyModePAC {
				t.Fatalf("SystemProxyStatus() = %+v, want {Enabled:true Mode:pac}", st)
			}
			if err := ClearPAC(); err != nil {
				t.Fatalf("ClearPAC failed: %v", err)
			}
			if st := SystemProxyStatus(); st.Enabled || st.Mode != ProxyModeNone {
				t.Fatalf("SystemProxyStatus() after clear = %+v, want {Enabled:false Mode:none}", st)
			}
		})
	}
}

func TestLinuxKDE_CommandFailurePropagates(t *testing.T) {
	binDir := t.TempDir()
	failScript := "#!/bin/sh\necho 'permission denied' >&2\nexit 1\n"
	if err := os.WriteFile(filepath.Join(binDir, "kwriteconfig6"), []byte(failScript), 0o755); err != nil {
		t.Fatalf("write fake kwriteconfig6: %v", err)
	}

	t.Setenv("XDG_CURRENT_DESKTOP", "KDE")
	t.Setenv("PATH", binDir)

	err := SetPAC("http://127.0.0.1:7654/pac/?t=1")
	if err == nil || !strings.Contains(err.Error(), "permission denied") {
		t.Fatalf("SetPAC err = %v, want error containing 'permission denied'", err)
	}

	err = ClearPAC()
	if err == nil || !strings.Contains(err.Error(), "permission denied") {
		t.Fatalf("ClearPAC err = %v, want error containing 'permission denied'", err)
	}
}

func TestLinuxGlobalProxy_GNOME_SetStatusClearAndGuardrail(t *testing.T) {
	binDir := t.TempDir()
	stateDir := t.TempDir()
	modeFile := filepath.Join(stateDir, "mode")
	hostFile := filepath.Join(stateDir, "host")

	gsettingsScript := "#!/bin/sh\n" +
		"action=\"$1\"; schema=\"$2\"; key=\"$3\"; val=\"$4\"\n" +
		"if [ \"$action\" = \"set\" ]; then\n" +
		"  if [ \"$schema\" = \"org.gnome.system.proxy\" ] && [ \"$key\" = \"mode\" ]; then\n" +
		"    printf \"'%s'\\n\" \"$val\" > " + modeFile + "\n" +
		"  elif [ \"$schema\" = \"org.gnome.system.proxy.http\" ] && [ \"$key\" = \"host\" ]; then\n" +
		"    printf \"'%s'\\n\" \"$val\" > " + hostFile + "\n" +
		"  fi\n" +
		"elif [ \"$action\" = \"get\" ]; then\n" +
		"  if [ \"$schema\" = \"org.gnome.system.proxy\" ] && [ \"$key\" = \"mode\" ]; then\n" +
		"    if [ -f " + modeFile + " ]; then IFS= read -r v < " + modeFile + "; printf '%s\\n' \"$v\"; else printf \"'none'\\n\"; fi\n" +
		"  elif [ \"$schema\" = \"org.gnome.system.proxy.http\" ] && [ \"$key\" = \"host\" ]; then\n" +
		"    if [ -f " + hostFile + " ]; then IFS= read -r v < " + hostFile + "; printf '%s\\n' \"$v\"; else printf \"''\\n\"; fi\n" +
		"  fi\n" +
		"fi\n"

	if err := os.WriteFile(filepath.Join(binDir, "gsettings"), []byte(gsettingsScript), 0o755); err != nil {
		t.Fatalf("write fake gsettings: %v", err)
	}

	t.Setenv("XDG_CURRENT_DESKTOP", "GNOME")
	t.Setenv("DESKTOP_SESSION", "gnome")
	t.Setenv("PATH", binDir)

	if SystemProxyStatus().Enabled {
		t.Fatal("expected proxy disabled initially")
	}
	if err := SetGlobalProxy("127.0.0.1", 7654); err != nil {
		t.Fatalf("SetGlobalProxy failed: %v", err)
	}
	if !SystemProxyStatus().Enabled {
		t.Fatal("expected proxy enabled after SetGlobalProxy")
	}
	if st := SystemProxyStatus(); !st.Enabled || st.Mode != ProxyModeGlobal {
		t.Fatalf("SystemProxyStatus() = %+v, want {Enabled:true Mode:global}", st)
	}
	if err := ClearGlobalProxy(); err != nil {
		t.Fatalf("ClearGlobalProxy failed: %v", err)
	}
	if SystemProxyStatus().Enabled {
		t.Fatal("expected proxy disabled after ClearGlobalProxy")
	}

	// Guardrail: corporate manual proxy must not be cleared by Snirect.
	_ = os.WriteFile(modeFile, []byte("'manual'\n"), 0o644)
	_ = os.WriteFile(hostFile, []byte("'proxy.corp.example'\n"), 0o644)
	if err := ClearGlobalProxy(); err != nil {
		t.Fatalf("ClearGlobalProxy failed on corporate proxy: %v", err)
	}
	if !SystemProxyStatus().Enabled {
		t.Fatal("ClearGlobalProxy must not clear non-loopback corporate proxy")
	}
}

func TestLinuxGlobalProxy_KDE_SetStatusClearAndGuardrail(t *testing.T) {
	binDir := t.TempDir()
	stateDir := t.TempDir()
	typeFile := filepath.Join(stateDir, "type")
	httpFile := filepath.Join(stateDir, "http")

	writeScript := "#!/bin/sh\n" +
		"while [ $# -gt 0 ]; do\n" +
		"  if [ \"$1\" = \"--key\" ]; then\n" +
		"    case \"$2\" in\n" +
		"      ProxyType) printf '%s\\n' \"$3\" > " + typeFile + " ;;\n" +
		"      httpProxy) printf '%s\\n' \"$3\" > " + httpFile + " ;;\n" +
		"    esac\n" +
		"  fi\n" +
		"  shift\n" +
		"done\n"

	readScript := "#!/bin/sh\n" +
		"while [ $# -gt 0 ]; do\n" +
		"  if [ \"$1\" = \"--key\" ]; then\n" +
		"    case \"$2\" in\n" +
		"      ProxyType) if [ -f " + typeFile + " ]; then IFS= read -r v < " + typeFile + "; printf '%s\\n' \"$v\"; fi ;;\n" +
		"      httpProxy) if [ -f " + httpFile + " ]; then IFS= read -r v < " + httpFile + "; printf '%s\\n' \"$v\"; fi ;;\n" +
		"    esac\n" +
		"  fi\n" +
		"  shift\n" +
		"done\n"

	if err := os.WriteFile(filepath.Join(binDir, "kwriteconfig6"), []byte(writeScript), 0o755); err != nil {
		t.Fatalf("write fake kwriteconfig6: %v", err)
	}
	if err := os.WriteFile(filepath.Join(binDir, "kreadconfig6"), []byte(readScript), 0o755); err != nil {
		t.Fatalf("write fake kreadconfig6: %v", err)
	}

	t.Setenv("XDG_CURRENT_DESKTOP", "KDE")
	t.Setenv("DESKTOP_SESSION", "plasma")
	t.Setenv("PATH", binDir)

	if SystemProxyStatus().Enabled {
		t.Fatal("expected proxy disabled initially")
	}
	if err := SetGlobalProxy("127.0.0.1", 7654); err != nil {
		t.Fatalf("SetGlobalProxy failed: %v", err)
	}
	if !SystemProxyStatus().Enabled {
		t.Fatal("expected proxy enabled after SetGlobalProxy")
	}
	if st := SystemProxyStatus(); !st.Enabled || st.Mode != ProxyModeGlobal {
		t.Fatalf("SystemProxyStatus() = %+v, want {Enabled:true Mode:global}", st)
	}
	if err := ClearGlobalProxy(); err != nil {
		t.Fatalf("ClearGlobalProxy failed: %v", err)
	}
	if SystemProxyStatus().Enabled {
		t.Fatal("expected proxy disabled after ClearGlobalProxy")
	}

	// Guardrail: corporate manual proxy must not be cleared by Snirect.
	_ = os.WriteFile(typeFile, []byte("1\n"), 0o644)
	_ = os.WriteFile(httpFile, []byte("http://proxy.corp.example:8080\n"), 0o644)
	if err := ClearGlobalProxy(); err != nil {
		t.Fatalf("ClearGlobalProxy failed on corporate proxy: %v", err)
	}
	if !SystemProxyStatus().Enabled {
		t.Fatal("ClearGlobalProxy must not clear non-loopback KDE corporate proxy")
	}
}

func TestLinuxDesktopDispatch_ErrorFormatting(t *testing.T) {
	t.Run("unset desktop wraps ErrUnsupportedDesktop with mode-specific hint", func(t *testing.T) {
		t.Setenv("XDG_CURRENT_DESKTOP", "")
		t.Setenv("DESKTOP_SESSION", "")

		for name, fn := range map[string]func() error{
			"SetPAC":         func() error { return SetPAC("http://127.0.0.1:7654/pac/") },
			"SetGlobalProxy": func() error { return SetGlobalProxy("127.0.0.1", 7654) },
		} {
			err := fn()
			if !errors.Is(err, ErrUnsupportedDesktop) {
				t.Fatalf("%s error %v must wrap ErrUnsupportedDesktop", name, err)
			}
			if !strings.Contains(err.Error(), "XDG_CURRENT_DESKTOP/DESKTOP_SESSION is unset") {
				t.Fatalf("%s error %q should explain unset desktop env", name, err.Error())
			}
			if !strings.Contains(err.Error(), "snirect proxy env") {
				t.Fatalf("%s error %q should include `snirect proxy env` hint", name, err.Error())
			}
		}

		for name, fn := range map[string]func() error{
			"ClearPAC":         ClearPAC,
			"ClearGlobalProxy": ClearGlobalProxy,
		} {
			err := fn()
			if !errors.Is(err, ErrUnsupportedDesktop) {
				t.Fatalf("%s error %v must wrap ErrUnsupportedDesktop", name, err)
			}
			if !strings.Contains(err.Error(), "XDG_CURRENT_DESKTOP/DESKTOP_SESSION is unset") {
				t.Fatalf("%s error %q should explain unset desktop env", name, err.Error())
			}
			if strings.Contains(err.Error(), "snirect proxy env") {
				t.Fatalf("%s error %q must not include set hint", name, err.Error())
			}
		}
	})

	t.Run("named unsupported desktop includes desktop name", func(t *testing.T) {
		t.Setenv("XDG_CURRENT_DESKTOP", "Sway")
		t.Setenv("DESKTOP_SESSION", "")

		err := SetGlobalProxy("127.0.0.1", 7654)
		if !errors.Is(err, ErrUnsupportedDesktop) {
			t.Fatalf("SetGlobalProxy error %v must wrap ErrUnsupportedDesktop", err)
		}
		if !strings.Contains(err.Error(), `"sway"`) || !strings.Contains(err.Error(), "snirect proxy env") {
			t.Fatalf("SetGlobalProxy error %q missing desktop name or hint", err.Error())
		}

		err = ClearGlobalProxy()
		if !errors.Is(err, ErrUnsupportedDesktop) {
			t.Fatalf("ClearGlobalProxy error %v must wrap ErrUnsupportedDesktop", err)
		}
		if !strings.Contains(err.Error(), `"sway"`) || strings.Contains(err.Error(), "snirect proxy env") {
			t.Fatalf("ClearGlobalProxy error %q unexpected wording", err.Error())
		}
	})

	t.Run("missing tools on global proxy use exact set vs clear hints", func(t *testing.T) {
		t.Setenv("PATH", t.TempDir())
		for _, de := range []string{"GNOME", "KDE"} {
			t.Setenv("XDG_CURRENT_DESKTOP", de)
			t.Setenv("DESKTOP_SESSION", "")

			setErr := SetGlobalProxy("127.0.0.1", 7654)
			if setErr == nil || !strings.Contains(setErr.Error(), "snirect proxy env") {
				t.Fatalf("SetGlobalProxy(%s) err = %v, want `snirect proxy env` hint", de, setErr)
			}
			clearErr := ClearGlobalProxy()
			if clearErr == nil || !strings.Contains(clearErr.Error(), "clear proxy environment variables manually if set") {
				t.Fatalf("ClearGlobalProxy(%s) err = %v, want manual clear hint", de, clearErr)
			}
		}
	})
}

func TestLinuxKDE_ReloadProxyConfig(t *testing.T) {
	t.Run("invokes dbus-send when present", func(t *testing.T) {
		binDir := t.TempDir()
		logFile := filepath.Join(t.TempDir(), "dbus.log")

		dbusScript := "#!/bin/sh\nprintf '%s\\n' \"$*\" >> " + logFile + "\n"
		if err := os.WriteFile(filepath.Join(binDir, "dbus-send"), []byte(dbusScript), 0o755); err != nil {
			t.Fatalf("write fake dbus-send: %v", err)
		}
		writeScript := "#!/bin/sh\nexit 0\n"
		if err := os.WriteFile(filepath.Join(binDir, "kwriteconfig6"), []byte(writeScript), 0o755); err != nil {
			t.Fatalf("write fake kwriteconfig6: %v", err)
		}

		t.Setenv("XDG_CURRENT_DESKTOP", "KDE")
		t.Setenv("PATH", binDir)

		if err := SetPAC("http://127.0.0.1:7654/pac/"); err != nil {
			t.Fatalf("SetPAC failed: %v", err)
		}
		if err := ClearPAC(); err != nil {
			t.Fatalf("ClearPAC failed: %v", err)
		}
		if err := SetGlobalProxy("127.0.0.1", 7654); err != nil {
			t.Fatalf("SetGlobalProxy failed: %v", err)
		}
		if err := ClearGlobalProxy(); err != nil {
			t.Fatalf("ClearGlobalProxy failed: %v", err)
		}

		data, err := os.ReadFile(logFile)
		if err != nil {
			t.Fatalf("read dbus log: %v", err)
		}
		lines := strings.Split(strings.TrimSpace(string(data)), "\n")
		if len(lines) != 4 {
			t.Fatalf("expected 4 dbus-send calls, got %d: %q", len(lines), string(data))
		}
		wantLine := "--type=signal /KIO/Scheduler org.kde.KIO.Scheduler.reparseSlaveConfiguration string:''"
		for i, line := range lines {
			if line != wantLine {
				t.Fatalf("dbus-send call %d = %q, want %q", i, line, wantLine)
			}
		}
	})

	t.Run("no-op when dbus-send is absent", func(t *testing.T) {
		t.Setenv("PATH", t.TempDir())
		reloadKDEProxyConfig()
	})
}
