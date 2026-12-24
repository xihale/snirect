package cli

import (
	"bytes"
	"context"
	"html"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
	"github.com/xihale/snirect/internal/config"
	"github.com/xihale/snirect/internal/rules"
	"github.com/xihale/snirect/internal/sysproxy"
)

var (
	ansiPattern       = regexp.MustCompile(`\x1b\[[0-9;]*m`)
	htmlTagPattern    = regexp.MustCompile(`<[^>]+>`)
	termCardPattern   = regexp.MustCompile(`(?s)<p class="term-bar">([^<]+)</p>\s*<pre>(.*?)</pre>`)
	fencedCodePattern = regexp.MustCompile("(?s)```.*?```")
	backtickPattern   = regexp.MustCompile("`([^`\n]+)`")
)

func repoRootFromCaller(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("failed to resolve test file path via runtime.Caller")
	}
	return filepath.Clean(filepath.Join(filepath.Dir(file), "..", ".."))
}

func readRepoFile(t *testing.T, relPath string) string {
	t.Helper()
	full := filepath.Join(repoRootFromCaller(t), filepath.FromSlash(relPath))
	data, err := os.ReadFile(full)
	if err != nil {
		t.Fatalf("failed to read %s: %v", relPath, err)
	}
	return string(data)
}

func isCommandDocumented(doc string, cmdPath []string) bool {
	if len(cmdPath) == 0 {
		return true
	}
	full := strings.Join(cmdPath, " ")
	if strings.Contains(doc, full) {
		return true
	}
	if len(cmdPath) >= 2 {
		prefix := strings.Join(cmdPath[:len(cmdPath)-1], " ")
		leaf := cmdPath[len(cmdPath)-1]
		if strings.Contains(doc, prefix+" ["+leaf+"]") {
			return true
		}

		prefixWithSpace := prefix + " "
		inlineDoc := fencedCodePattern.ReplaceAllString(doc, "")
		for _, match := range backtickPattern.FindAllStringSubmatch(inlineDoc, -1) {
			span := strings.ReplaceAll(match[1], `\|`, "|")
			if !strings.HasPrefix(span, prefixWithSpace) {
				continue
			}
			rest := strings.TrimPrefix(span, prefixWithSpace)
			for _, alt := range strings.Split(rest, "|") {
				fields := strings.Fields(alt)
				if len(fields) > 0 && fields[0] == leaf {
					return true
				}
			}
		}
	}
	return false
}

func walkVisibleCommands(cmd *cobra.Command, path []string, visit func(c *cobra.Command, cmdPath []string)) {
	visit(cmd, path)
	for _, sub := range cmd.Commands() {
		if sub.Hidden || sub.Name() == "help" {
			continue
		}
		next := append(append([]string(nil), path...), sub.Name())
		walkVisibleCommands(sub, next, visit)
	}
}

func TestCLIDocsMatchRegisteredCommands(t *testing.T) {
	cliDoc := readRepoFile(t, "docs/cli.md")

	walkVisibleCommands(rootCmd, []string{rootCmd.Name()}, func(cmd *cobra.Command, cmdPath []string) {
		if len(cmdPath) > 1 && !isCommandDocumented(cliDoc, cmdPath) {
			t.Errorf("docs/cli.md is missing visible CLI command %q", strings.Join(cmdPath, " "))
		}

		checkFlags := func(fs *pflag.FlagSet) {
			fs.VisitAll(func(f *pflag.Flag) {
				if f.Hidden || f.Name == "help" {
					return
				}
				longFlag := "--" + f.Name
				if !strings.Contains(cliDoc, longFlag) {
					t.Errorf("docs/cli.md is missing visible flag %q for command %q", longFlag, strings.Join(cmdPath, " "))
				}
			})
		}

		checkFlags(cmd.Flags())
		checkFlags(cmd.PersistentFlags())
	})
}

func extractTerminalCards(htmlDoc string) map[string]string {
	cards := make(map[string]string)
	for _, m := range termCardPattern.FindAllStringSubmatch(htmlDoc, -1) {
		title := strings.TrimSpace(html.UnescapeString(m[1]))
		body := html.UnescapeString(htmlTagPattern.ReplaceAllString(m[2], ""))
		cards[title] = body
	}
	return cards
}

func stripANSI(s string) string {
	return ansiPattern.ReplaceAllString(s, "")
}

func TestSiteTerminalCardsMatchCLIOutput(t *testing.T) {
	indexHTML := readRepoFile(t, "site/index.html")
	cards := extractTerminalCards(indexHTML)

	builtinRules, err := rules.LoadRules()
	if err != nil {
		t.Fatalf("rules.LoadRules() error = %v", err)
	}

	t.Run("snirect rules match zh.wikipedia.org", func(t *testing.T) {
		card, ok := cards["snirect rules match zh.wikipedia.org"]
		if !ok {
			t.Fatal("site/index.html missing terminal card for 'snirect rules match zh.wikipedia.org'")
		}
		cfg := config.PreparsedDefaultConfig
		var buf bytes.Buffer
		if err := runRulesMatch(context.Background(), &buf, "zh.wikipedia.org", &cfg, builtinRules, false); err != nil {
			t.Fatalf("runRulesMatch error = %v", err)
		}
		want := strings.TrimSpace(stripANSI(buf.String()))
		got := strings.TrimSpace(card)
		if got != want {
			t.Errorf("site/index.html 'snirect rules match zh.wikipedia.org' card drifted:\ngot:\n%s\n\nwant:\n%s", got, want)
		}
	})

	t.Run("snirect rules list", func(t *testing.T) {
		card, ok := cards["snirect rules list"]
		if !ok {
			t.Fatal("site/index.html missing terminal card for 'snirect rules list'")
		}
		var buf bytes.Buffer
		printRulesTo(&buf, builtinRules)
		actualOutput := stripANSI(buf.String())

		actualLines := make(map[string]bool)
		var firstActualLine string
		for _, line := range strings.Split(actualOutput, "\n") {
			if firstActualLine == "" && strings.TrimSpace(line) != "" {
				firstActualLine = line
			}
			actualLines[line] = true
		}

		cardLines := strings.Split(strings.TrimSpace(card), "\n")
		if len(cardLines) == 0 {
			t.Fatal("site/index.html 'snirect rules list' card is empty")
		}
		if cardLines[0] != firstActualLine {
			t.Errorf("site/index.html 'snirect rules list' header = %q, want %q", cardLines[0], firstActualLine)
		}
		for _, line := range cardLines {
			trimmed := strings.TrimSpace(line)
			if trimmed == "" || trimmed == "..." {
				continue
			}
			if !actualLines[line] {
				t.Errorf("site/index.html 'snirect rules list' line %q not found verbatim in printRulesTo output", line)
			}
		}
	})

	t.Run("snirect status", func(t *testing.T) {
		card, ok := cards["snirect status"]
		if !ok {
			t.Fatal("site/index.html missing terminal card for 'snirect status'")
		}
		if strings.Contains(card, "Trust:") {
			t.Errorf("site/index.html 'snirect status' card still contains stale single-line 'Trust:' row")
		}
		if !strings.Contains(card, "System:") {
			t.Errorf("site/index.html 'snirect status' card must include per-store trust rows (e.g. 'System:')")
		}

		var buf bytes.Buffer
		renderStatusTo(&buf, statusView{
			appDir:       "/home/user/.config/snirect",
			configPort:   7654,
			portOccupied: true,
			portOwner:    "snirect",
			trustReport: sysproxy.TrustReport{
				CertPath:   "/home/user/.config/snirect/certs/root.crt",
				CertExists: true,
				System:     sysproxy.StoreTrust{Name: "System", Present: true, State: sysproxy.TrustInstalled},
				Chrome:     sysproxy.StoreTrust{Name: "Chrome NSS", Present: true, State: sysproxy.TrustInstalled},
				Firefox:    sysproxy.StoreTrust{Name: "Firefox", Present: true, State: sysproxy.TrustInstalled},
			},
			systemProxy: true,
		})
		actualOutput := stripANSI(buf.String())
		actualLines := make(map[string]bool)
		for _, line := range strings.Split(actualOutput, "\n") {
			actualLines[line] = true
		}

		for _, line := range strings.Split(strings.TrimSpace(card), "\n") {
			trimmed := strings.TrimSpace(line)
			if trimmed == "" || trimmed == "..." {
				continue
			}
			if !actualLines[line] {
				t.Errorf("site/index.html 'snirect status' line %q not found verbatim in renderStatusTo output", line)
			}
		}
	})
}

func TestRuleSyncPrivacyWordingConsistent(t *testing.T) {
	files := []string{
		"README.md",
		"docs/rules.md",
		"site/index.html",
		"site/DESIGN.md",
	}
	for _, relPath := range files {
		content := readRepoFile(t, relPath)
		if strings.Contains(content, "运行时不联网拉取") {
			t.Errorf("%s still contains stale rule-sync claim '运行时不联网拉取'", relPath)
		}
		if !strings.Contains(content, "snirect rules update") {
			t.Errorf("%s should mention explicit 'snirect rules update'", relPath)
		}
		if !strings.Contains(content, "auto_update") {
			t.Errorf("%s should mention opt-in 'auto_update'", relPath)
		}
	}
}
