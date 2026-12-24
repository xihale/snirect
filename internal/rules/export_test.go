package rules

import (
	"fmt"
	"os/exec"
	"slices"
	"strings"
	"testing"
)

func TestExportDomains(t *testing.T) {
	r := NewRules()
	r.AlterHostname = map[string]string{
		"*github.com":      "", // suffix
		"api.github.com":   "", // exact, covered by *github.com
		"*nyaa.si":         "", // suffix
		"*sukebei.nyaa.si": "", // suffix nested under *nyaa.si
	}
	r.CertVerify = map[string]interface{}{
		"gemini.gstatic.com": false, // union across maps: covered by *gstatic.com below
	}
	r.Hosts = map[string]string{
		"*gstatic.com": "1.2.3.4",
		"*.t.me":       "1.2.3.4",
		"t.me":         "1.2.3.4", // exact, covered by *.t.me
	}
	r.IgnoreExpiry = map[string]bool{
		"*cdn-telegram.org":     true,
		"cdn1.cdn-telegram.org": true, // covered by *cdn-telegram.org
	}
	r.Init()

	suffixes, exacts := r.ExportDomains()

	wantSuffixes := []string{"cdn-telegram.org", "github.com", "gstatic.com", "nyaa.si", "t.me"}
	if !slices.Equal(suffixes, wantSuffixes) {
		t.Errorf("ExportDomains() suffixes = %v, want %v", suffixes, wantSuffixes)
	}
	// Nothing survives on the exact side: every exact key is covered by a suffix.
	if len(exacts) != 0 {
		t.Errorf("ExportDomains() exacts = %v, want empty", exacts)
	}
}

func TestExportDomains_KeepsUncoveredExacts(t *testing.T) {
	// The docker.io family has no suffix rule — snirect only knows specific
	// vhosts. Those must stay exact so the export never routes hosts
	// snirect has no rule for.
	r := NewRules()
	r.Hosts = map[string]string{
		"docker.io":            "1.2.3.4",
		"registry-1.docker.io": "1.2.3.4",
	}
	r.Init()

	suffixes, exacts := r.ExportDomains()

	if len(suffixes) != 0 {
		t.Errorf("ExportDomains() suffixes = %v, want empty", suffixes)
	}
	want := []string{"docker.io", "registry-1.docker.io"}
	if !slices.Equal(exacts, want) {
		t.Errorf("ExportDomains() exacts = %v, want %v", exacts, want)
	}
}

func TestExportDomains_BuiltinSmoke(t *testing.T) {
	r, err := LoadRules()
	if err != nil {
		t.Fatalf("LoadRules() error = %v", err)
	}
	suffixes, exacts := r.ExportDomains()

	if len(suffixes) < 100 || len(exacts) < 10 {
		t.Fatalf("ExportDomains() = %d suffixes, %d exacts; builtin set should be much larger", len(suffixes), len(exacts))
	}

	// docker.io has no suffix rule in the builtin set; its vhost pins must
	// survive minimization as exact entries.
	if !slices.Contains(exacts, "docker.io") {
		t.Errorf("ExportDomains() exacts missing uncovered builtin host docker.io")
	}

	// Invariants after minimization: no duplicates, no exact covered by any
	// suffix, no suffix nested under another, both lists sorted.
	seen := map[string]bool{}
	for _, e := range exacts {
		if seen[e] {
			t.Errorf("duplicate exact %q", e)
		}
		seen[e] = true
		for _, s := range suffixes {
			if e == s || strings.HasSuffix(e, "."+s) {
				t.Errorf("exact %q still covered by suffix %q", e, s)
			}
		}
	}
	for i, s := range suffixes {
		if seen[s] {
			t.Errorf("duplicate suffix %q", s)
		}
		seen[s] = true
		if i > 0 && suffixes[i-1] >= s {
			t.Errorf("suffixes not sorted at %d: %v", i, suffixes)
		}
		for j, w := range suffixes {
			if j != i && strings.HasSuffix(s, "."+w) {
				t.Errorf("suffix %q still nested under %q", s, w)
			}
		}
	}
	if !slices.IsSorted(exacts) {
		t.Errorf("exacts not sorted: %v", exacts)
	}
}

func TestFormatDAE(t *testing.T) {
	// Format* render verbatim; ordering is ExportDomains' job.
	got := FormatDAE([]string{"a.com", "b.com"}, []string{"x.org"}, "mygroup")
	want := "domain(\n" +
		"    suffix: a.com\n" +
		"    suffix: b.com\n" +
		"    full: x.org\n" +
		") -> mygroup\n"
	if got != want {
		t.Errorf("FormatDAE() =\n%q\nwant\n%q", got, want)
	}
}

func TestFormatClash(t *testing.T) {
	got := FormatClash([]string{"a.com", "b.com"}, []string{"x.org"}, "PROXY")
	want := "- DOMAIN-SUFFIX,a.com,PROXY\n" +
		"- DOMAIN-SUFFIX,b.com,PROXY\n" +
		"- DOMAIN,x.org,PROXY\n"
	if got != want {
		t.Errorf("FormatClash() =\n%q\nwant\n%q", got, want)
	}
}

func TestFormatPAC(t *testing.T) {
	got := FormatPAC([]string{"x.com", "bsky.app"}, []string{"docker.io"}, "127.0.0.1", 7654)

	for _, wantSubstr := range []string{
		"var exactHosts = {\n  \"docker.io\": 1\n};",
		"var suffixDomains = {\n  \"x.com\": 1,\n  \"bsky.app\": 1\n};",
		`var proxy = "PROXY 127.0.0.1:7654";`,
		`var direct = "DIRECT";`,
		"var hasOwnProperty = Object.prototype.hasOwnProperty;",
		"function FindProxyForURL(url, host)",
	} {
		if !strings.Contains(got, wantSubstr) {
			t.Errorf("FormatPAC() missing %q\ngot:\n%s", wantSubstr, got)
		}
	}

	// Ensure ES5 compatibility: no let/const/arrow functions.
	for _, forbidden := range []string{"let ", "const ", "=>"} {
		if strings.Contains(got, forbidden) {
			t.Errorf("FormatPAC() contains non-ES5 syntax %q", forbidden)
		}
	}
}

func TestFormatPAC_IPv6Host(t *testing.T) {
	got := FormatPAC(nil, []string{"docker.io"}, "::1", 8080)
	if !strings.Contains(got, `var proxy = "PROXY [::1]:8080";`) {
		t.Errorf("FormatPAC() IPv6 proxy formatting wrong:\n%s", got)
	}
	if !strings.Contains(got, "var suffixDomains = {};") {
		t.Errorf("FormatPAC() empty suffixDomains wrong:\n%s", got)
	}
}

func TestFormatPAC_BuiltinDomainsAndEval(t *testing.T) {
	r, err := LoadRules()
	if err != nil {
		t.Fatalf("LoadRules() error = %v", err)
	}
	suffixes, exacts := r.ExportDomains()
	pac := FormatPAC(suffixes, exacts, "127.0.0.1", 7654)

	// Must include newer built-in domains.
	for _, want := range []string{`"bsky.app": 1`, `"twitter.com": 1`, `"x.com": 1`, `"docker.io": 1`} {
		if !strings.Contains(pac, want) {
			t.Errorf("generated PAC missing %s", want)
		}
	}
	// Must contain no wildcard keys and no broad TLDs.
	for _, bad := range []string{`"*"`, `"*`, `"co.jp": 1`, `"co.uk": 1`, `"co.nz": 1`, `"com.tw": 1`} {
		if strings.Contains(pac, bad) {
			t.Errorf("generated PAC unexpectedly contains %s", bad)
		}
	}

	// If node is available, execute FindProxyForURL directly to verify runtime routing logic.
	nodePath, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not installed; skipping JS execution check")
	}

	driver := pac + `
var tests = [
  ["https://docker.io/", "docker.io", "PROXY 127.0.0.1:7654"],
  ["https://unrelated.docker.io/", "unrelated.docker.io", "DIRECT"],
  ["https://x.com/", "x.com", "PROXY 127.0.0.1:7654"],
  ["https://api.x.com/", "api.x.com", "PROXY 127.0.0.1:7654"],
  ["https://a.b.x.com/", "a.b.x.com", "PROXY 127.0.0.1:7654"],
  ["https://notx.com/", "notx.com", "DIRECT"],
  ["https://bsky.app/", "bsky.app", "PROXY 127.0.0.1:7654"],
  ["https://twitter.com/", "twitter.com", "PROXY 127.0.0.1:7654"],
  ["https://GITHUB.COM./", "GITHUB.COM.", "PROXY 127.0.0.1:7654"],
  ["https://example.co.jp/", "example.co.jp", "DIRECT"],
  ["https://example.co.uk/", "example.co.uk", "DIRECT"],
  ["https://constructor/", "constructor", "DIRECT"],
  ["https://toString/", "toString", "DIRECT"],
  ["https://localhost/", "localhost", "DIRECT"],
  ["", "", "DIRECT"]
];
for (var i = 0; i < tests.length; i++) {
  var got = FindProxyForURL(tests[i][0], tests[i][1]);
  if (got !== tests[i][2]) {
    console.error("FAIL host=" + tests[i][1] + " got=" + got + " want=" + tests[i][2]);
    process.exit(1);
  }
}
`
	cmd := exec.Command(nodePath, "-e", driver)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("node PAC evaluation failed: %v\noutput:\n%s", err, string(out))
	}
}

func TestIsCoveredBySuffix(t *testing.T) {
	suffixSet := map[string]struct{}{
		"github.com":  {},
		"sub.foo.org": {},
	}
	cases := []struct {
		domain string
		want   bool
	}{
		{"github.com", true},
		{"api.github.com", true},
		{"a.b.c.github.com", true},
		{"notgithub.com", false},
		{"github.com.evil.org", false},
		{"foo.org", false},
		{"sub.foo.org", true},
		{"deep.sub.foo.org", true},
		{".github.com", true},
		{"", false},
	}
	for _, tc := range cases {
		if got := IsCoveredBySuffix(tc.domain, suffixSet); got != tc.want {
			t.Errorf("IsCoveredBySuffix(%q) = %v, want %v", tc.domain, got, tc.want)
		}
	}
	if IsCoveredBySuffix("github.com", nil) {
		t.Errorf("IsCoveredBySuffix with nil map should return false")
	}
}

func TestExportDomains_ExcludedParentAndNestedSuffixes(t *testing.T) {
	r := NewRules()
	r.AlterHostname = map[string]string{
		"*.example.com":          "",
		"*.sub.example.com":      "",
		"*.deep.sub.example.com": "",
		"*.blocked.org":          "",
		"*.child.blocked.org":    "",
		"*a.b.c.net":             "",
		"*.b.c.net":              "",
		"*.c.net":                "",
	}
	r.Hosts = map[string]string{
		"other.example.com":   "1.2.3.4", // not covered because example.com suffix is excluded
		"api.sub.example.com": "1.2.3.4", // covered by surviving sub.example.com
		"x.blocked.org":       "1.2.3.4", // excluded by *.blocked.org
		"bare.only.io":        "1.2.3.4", // uncovered exact host
	}
	r.Exclude = []string{
		"example.com",   // exact exclude: drops example.com suffix, keeps sub.example.com & other.example.com
		"*.blocked.org", // wildcard exclude: drops blocked.org, child.blocked.org, and x.blocked.org
	}
	r.Init()

	suffixes, exacts := r.ExportDomains()
	wantSuffixes := []string{"c.net", "sub.example.com"}
	wantExacts := []string{"bare.only.io", "other.example.com"}
	if !slices.Equal(suffixes, wantSuffixes) {
		t.Errorf("ExportDomains() suffixes = %v, want %v", suffixes, wantSuffixes)
	}
	if !slices.Equal(exacts, wantExacts) {
		t.Errorf("ExportDomains() exacts = %v, want %v", exacts, wantExacts)
	}
}

func TestExportDomains_UninitializedRulesAndEdgeCases(t *testing.T) {
	// Nil Rules returns nil, nil.
	var nilRules *Rules
	if s, e := nilRules.ExportDomains(); s != nil || e != nil {
		t.Fatalf("nil Rules.ExportDomains() = (%v, %v), want (nil, nil)", s, e)
	}

	// Uninitialized Rules (Init() NOT called) must still evaluate Exclude rules
	// and preserve exact normalization for uppercase, whitespace, trailing/leading dots.
	r := NewRules()
	r.AlterHostname = map[string]string{
		"  *.GitHub.COM.":    "",
		"*Sub.GitHub.COM":    "",
		"*.Skip.Example.Net": "",
		"*.Keep.Example.Net": "",
		"*..leading.test":    "",
	}
	r.Hosts = map[string]string{
		"API.GITHUB.COM.":  "1.2.3.4", // covered by github.com
		"Skip.Example.Net": "1.2.3.4", // excluded
		"Exact.Host.IO.":   "1.2.3.4", // uncovered exact
		".leading.test":    "1.2.3.4", // exact with leading dot; matches suffix ".leading.test"
	}
	r.Exclude = []string{
		"*.skip.example.net",
	}

	suffixes, exacts := r.ExportDomains()
	wantSuffixes := []string{".leading.test", "github.com", "keep.example.net"}
	wantExacts := []string{"exact.host.io"}
	if !slices.Equal(suffixes, wantSuffixes) {
		t.Errorf("uninitialized ExportDomains() suffixes = %v, want %v", suffixes, wantSuffixes)
	}
	if !slices.Equal(exacts, wantExacts) {
		t.Errorf("uninitialized ExportDomains() exacts = %v, want %v", exacts, wantExacts)
	}
}

func makeSyntheticExportRules(n int) *Rules {
	r := NewRules()
	for i := 0; i < n; i++ {
		base := fmt.Sprintf("domain-%04d.example.net", i)
		switch i % 4 {
		case 0:
			r.AlterHostname["*."+base] = ""
		case 1:
			r.AlterHostname["*sub."+base] = ""
			r.Hosts["api."+base] = "1.2.3.4"
		case 2:
			r.CertVerify["*"+base] = false
		default:
			r.IgnoreExpiry["exact-"+base] = true
		}
	}
	r.Exclude = []string{"*.excluded-a.example.net", "excluded-b.example.net"}
	r.Init()
	return r
}

func BenchmarkExportDomains(b *testing.B) {
	builtin, err := LoadRules()
	if err != nil {
		b.Fatalf("LoadRules() error = %v", err)
	}

	b.Run("builtin", func(b *testing.B) {
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			_, _ = builtin.ExportDomains()
		}
	})

	for _, count := range []int{500, 2000, 4000} {
		r := makeSyntheticExportRules(count)
		b.Run(fmt.Sprintf("%d_rules", count), func(b *testing.B) {
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				_, _ = r.ExportDomains()
			}
		})
	}
}
