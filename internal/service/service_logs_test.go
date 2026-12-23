package service

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/xihale/snirect/internal/config"
)

func TestRenderDarwinPlistIncludesLogPaths(t *testing.T) {
	logPath := "/Users/alice/Library/Logs/snirect/snirect.log"
	got := renderDarwinPlist("com.xihale.snirect", "/usr/local/bin/snirect", []string{"run", "-s"}, logPath)

	for _, want := range []string{
		"<key>Label</key>",
		"<string>com.xihale.snirect</string>",
		"<string>/usr/local/bin/snirect</string>",
		"<string>run</string>",
		"<string>-s</string>",
		"<key>StandardOutPath</key>",
		"<key>StandardErrorPath</key>",
		"<string>" + logPath + "</string>",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("plist missing %q:\n%s", want, got)
		}
	}

	if count := strings.Count(got, "<string>"+logPath+"</string>"); count != 2 {
		t.Fatalf("expected log path twice (stdout & stderr), got %d:\n%s", count, got)
	}
}

func TestRenderDarwinPlistEscapesXML(t *testing.T) {
	logPath := "/Users/a&b/Library/Logs/snirect/snirect.log"
	got := renderDarwinPlist("com.xihale.snirect", "/opt/a&b/snirect", []string{"run"}, logPath)
	if !strings.Contains(got, "/Users/a&amp;b/Library/Logs/snirect/snirect.log") {
		t.Fatalf("expected XML-escaped log path in plist:\n%s", got)
	}
	if !strings.Contains(got, "/opt/a&amp;b/snirect") {
		t.Fatalf("expected XML-escaped exe path in plist:\n%s", got)
	}
}

func TestWindowsDefaultServiceLogPathGeneration(t *testing.T) {
	localAppData := filepath.Join(t.TempDir(), "LocalAppData")
	t.Setenv("LOCALAPPDATA", localAppData)

	got, err := config.DefaultServiceLogPathFor("windows")
	if err != nil {
		t.Fatalf("DefaultServiceLogPathFor(windows) error: %v", err)
	}
	want := filepath.Join(localAppData, "snirect", "Logs", "snirect.log")
	if got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}
