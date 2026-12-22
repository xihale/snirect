//go:build linux

package sysproxy

import (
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

			if IsSystemProxySet() {
				t.Fatal("expected proxy disabled initially")
			}
			if err := SetPAC("http://127.0.0.1:7654/pac/?t=1"); err != nil {
				t.Fatalf("SetPAC failed: %v", err)
			}
			if !IsSystemProxySet() {
				t.Fatal("expected proxy enabled after SetPAC")
			}
			if err := ClearPAC(); err != nil {
				t.Fatalf("ClearPAC failed: %v", err)
			}
			if IsSystemProxySet() {
				t.Fatal("expected proxy disabled after ClearPAC")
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
