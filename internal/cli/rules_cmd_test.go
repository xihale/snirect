package cli

import (
	"bytes"
	"testing"

	"github.com/xihale/snirect/internal/rules"
)

func TestRulesExportPAC(t *testing.T) {
	origHost := rulesPACHost
	origPort := rulesPACPort
	defer func() {
		rulesPACHost = origHost
		rulesPACPort = origPort
	}()

	r, err := rules.LoadRules()
	if err != nil {
		t.Fatalf("LoadRules: %v", err)
	}
	suffixes, exacts := r.ExportDomains()

	t.Run("default flags", func(t *testing.T) {
		rulesPACHost = "127.0.0.1"
		rulesPACPort = 7654
		var buf bytes.Buffer
		exportPACCmd.SetOut(&buf)
		defer exportPACCmd.SetOut(nil)

		if err := runPACExport(exportPACCmd, nil); err != nil {
			t.Fatalf("runPACExport: %v", err)
		}
		want := rules.FormatPAC(suffixes, exacts, "127.0.0.1", 7654)
		if buf.String() != want {
			t.Fatalf("export pac output mismatch (len %d vs %d)", buf.Len(), len(want))
		}
	})

	t.Run("custom host and port", func(t *testing.T) {
		rulesPACHost = "192.168.1.10"
		rulesPACPort = 9000
		var buf bytes.Buffer
		exportPACCmd.SetOut(&buf)
		defer exportPACCmd.SetOut(nil)

		if err := runPACExport(exportPACCmd, nil); err != nil {
			t.Fatalf("runPACExport: %v", err)
		}
		want := rules.FormatPAC(suffixes, exacts, "192.168.1.10", 9000)
		if buf.String() != want {
			t.Fatalf("export pac custom host/port output mismatch (len %d vs %d)", buf.Len(), len(want))
		}
	})
}
