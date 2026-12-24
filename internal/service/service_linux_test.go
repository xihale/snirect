//go:build linux

package service

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRenderLinuxUnit_IncludesExecReload(t *testing.T) {
	unit := renderLinuxUnit(`"/usr/bin/snirect" run`)
	if !strings.Contains(unit, "ExecReload=/bin/kill -HUP $MAINPID") {
		t.Fatalf("generated Linux systemd unit missing ExecReload:\n%s", unit)
	}
	if !strings.Contains(unit, `ExecStart="/usr/bin/snirect" run`) {
		t.Fatalf("generated Linux systemd unit missing ExecStart:\n%s", unit)
	}
}

func TestPackagedSystemdUnit_IncludesExecReload(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "packaging", "snirect.service"))
	if err != nil {
		t.Fatalf("read packaging/snirect.service: %v", err)
	}
	if !strings.Contains(string(data), "ExecReload=/bin/kill -HUP $MAINPID") {
		t.Fatalf("packaging/snirect.service missing ExecReload:\n%s", string(data))
	}
}
