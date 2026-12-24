package rules

import (
	"net"
	"sort"
	"strconv"
	"strings"
)

// hasParentSuffix reports whether domain has a strict parent suffix present in
// suffixSet (i.e. some w in suffixSet satisfies strings.HasSuffix(domain, "."+w)).
// It walks dot boundaries in O(labels) time without heap allocations.
func hasParentSuffix(domain string, suffixSet map[string]struct{}) bool {
	for rest := domain; ; {
		dot := strings.IndexByte(rest, '.')
		if dot < 0 {
			return false
		}
		rest = rest[dot+1:]
		if _, ok := suffixSet[rest]; ok {
			return true
		}
	}
}

// IsCoveredBySuffix reports whether domain equals any entry in suffixSet or is
// a subdomain of one (i.e. domain == s || strings.HasSuffix(domain, "."+s)).
// It walks dot boundaries in O(labels) time without heap allocations.
func IsCoveredBySuffix(domain string, suffixSet map[string]struct{}) bool {
	if _, ok := suffixSet[domain]; ok {
		return true
	}
	return hasParentSuffix(domain, suffixSet)
}

// ExportDomains returns the normalized, minimized set of host patterns that
// snirect knows how to handle — the union of all keys across the four rule
// maps (AlterHostname, CertVerify, Hosts, IgnoreExpiry). This is exactly the
// domain set an upstream router (dae, clash, ...) should send snirect's way:
// a host matching no pattern here gains nothing from being routed to snirect.
//
// Patterns are normalized following MatchHost's semantics:
//   - "*.example.com" and the undotted-prefix "*example.com" both become the
//     suffix "example.com" (matches the domain itself and any subdomain);
//   - a bare "example.com" stays exact.
//
// The undotted form technically also matches strings like "notexample.com",
// which DOMAIN-SUFFIX / suffix: do not; upstream rule lists only use it to
// mean "the domain and its subdomains", so the suffix mapping is the right
// one for routing purposes.
//
// The result is minimized so exported lists stay short without changing what
// they cover: a suffix nested under a wider suffix is dropped (sukebei.nyaa.si
// under nyaa.si), and an exact host covered by any suffix is dropped
// (api.github.com under github.com). Exact hosts with no covering suffix —
// e.g. the docker.io family, where snirect only knows specific vhosts — are
// kept, so the export never routes hosts snirect has no rule for. Both lists
// are sorted alphabetically for stable output.
func (r *Rules) ExportDomains() (suffixes, exacts []string) {
	if r == nil {
		return nil, nil
	}

	r.mu.RLock()
	suffixSet := make(map[string]struct{})
	exactSet := make(map[string]struct{})
	normalize := func(pattern string) {
		p := strings.ToLower(strings.TrimSpace(strings.TrimSuffix(pattern, ".")))
		switch {
		case strings.HasPrefix(p, "*."):
			suffixSet[p[2:]] = struct{}{}
		case strings.HasPrefix(p, "*"):
			suffixSet[p[1:]] = struct{}{}
		case p != "":
			exactSet[p] = struct{}{}
		}
	}
	for k := range r.AlterHostname {
		normalize(k)
	}
	for k := range r.CertVerify {
		normalize(k)
	}
	for k := range r.Hosts {
		normalize(k)
	}
	for k := range r.IgnoreExpiry {
		normalize(k)
	}

	hasExcludes := (r.initialized && r.hasExcludes) || (!r.initialized && len(r.Exclude) > 0)
	if hasExcludes {
		for s := range suffixSet {
			if r.isExcludedLocked(s) {
				delete(suffixSet, s)
			}
		}
		for e := range exactSet {
			if _, ok := suffixSet[e]; ok {
				delete(exactSet, e)
				continue
			}
			if r.isExcludedLocked(e) {
				delete(exactSet, e)
			}
		}
	}
	r.mu.RUnlock()

	suffixes = make([]string, 0, len(suffixSet))
	for s := range suffixSet {
		// Nested under a different, wider suffix? Drop it — matching the
		// wider one already routes every host this one would.
		if !hasParentSuffix(s, suffixSet) {
			suffixes = append(suffixes, s)
		}
	}

	exacts = make([]string, 0, len(exactSet))
	for e := range exactSet {
		if !IsCoveredBySuffix(e, suffixSet) {
			exacts = append(exacts, e)
		}
	}

	sort.Strings(suffixes)
	sort.Strings(exacts)
	return suffixes, exacts
}

// FormatDAE renders the domain set as a dae routing block:
//
//	domain(
//	    suffix: github.com
//	    full: docker.io
//	) -> proxy
//
// Conditions inside one domain() are OR-ed by dae, so a single block is all a
// user needs to paste into their routing section. Suffixes come first, then
// exact hosts, each group alphabetically.
func FormatDAE(suffixes, exacts []string, policy string) string {
	var b strings.Builder
	b.WriteString("domain(\n")
	for _, s := range suffixes {
		b.WriteString("    suffix: ")
		b.WriteString(s)
		b.WriteString("\n")
	}
	for _, e := range exacts {
		b.WriteString("    full: ")
		b.WriteString(e)
		b.WriteString("\n")
	}
	b.WriteString(") -> ")
	b.WriteString(policy)
	b.WriteString("\n")
	return b.String()
}

// FormatClash renders the domain set as clash/mihomo rule lines:
//
//   - DOMAIN-SUFFIX,github.com,proxy
//   - DOMAIN,docker.io,proxy
//
// Ready to paste into a rules list. Suffixes come first, then exact hosts,
// each group alphabetically.
func FormatClash(suffixes, exacts []string, policy string) string {
	var b strings.Builder
	for _, s := range suffixes {
		b.WriteString("- DOMAIN-SUFFIX,")
		b.WriteString(s)
		b.WriteString(",")
		b.WriteString(policy)
		b.WriteString("\n")
	}
	for _, e := range exacts {
		b.WriteString("- DOMAIN,")
		b.WriteString(e)
		b.WriteString(",")
		b.WriteString(policy)
		b.WriteString("\n")
	}
	return b.String()
}

// FormatPAC renders the domain set as an ES5-compatible Proxy Auto-Config (PAC)
// script with separate exact-host and domain-suffix lookup maps. FindProxyForURL
// checks exact hosts first, then walks domain suffixes with hasOwnProperty, and
// returns DIRECT for all other hosts.
func FormatPAC(suffixes, exacts []string, host string, port int) string {
	var b strings.Builder

	writeJSMap := func(name string, items []string) {
		b.WriteString("var ")
		b.WriteString(name)
		b.WriteString(" = {")
		if len(items) > 0 {
			b.WriteString("\n")
			for i, item := range items {
				b.WriteString("  ")
				b.WriteString(strconv.Quote(item))
				b.WriteString(": 1")
				if i < len(items)-1 {
					b.WriteString(",")
				}
				b.WriteString("\n")
			}
		}
		b.WriteString("};\n\n")
	}

	writeJSMap("exactHosts", exacts)
	writeJSMap("suffixDomains", suffixes)

	proxyAddr := net.JoinHostPort(host, strconv.Itoa(port))
	b.WriteString("var proxy = ")
	b.WriteString(strconv.Quote("PROXY " + proxyAddr))
	b.WriteString(";\n")
	b.WriteString("var direct = \"DIRECT\";\n")
	b.WriteString("var hasOwnProperty = Object.prototype.hasOwnProperty;\n\n")
	b.WriteString("function FindProxyForURL(url, host) {\n")
	b.WriteString("  if (!host) {\n")
	b.WriteString("    return direct;\n")
	b.WriteString("  }\n")
	b.WriteString("  host = host.toLowerCase();\n")
	b.WriteString("  while (host.length > 0 && host.charAt(host.length - 1) === \".\") {\n")
	b.WriteString("    host = host.substring(0, host.length - 1);\n")
	b.WriteString("  }\n")
	b.WriteString("  if (hasOwnProperty.call(exactHosts, host)) {\n")
	b.WriteString("    return proxy;\n")
	b.WriteString("  }\n")
	b.WriteString("  var suffix = host;\n")
	b.WriteString("  while (true) {\n")
	b.WriteString("    if (hasOwnProperty.call(suffixDomains, suffix)) {\n")
	b.WriteString("      return proxy;\n")
	b.WriteString("    }\n")
	b.WriteString("    var dot = suffix.indexOf(\".\");\n")
	b.WriteString("    if (dot === -1) {\n")
	b.WriteString("      return direct;\n")
	b.WriteString("    }\n")
	b.WriteString("    suffix = suffix.substring(dot + 1);\n")
	b.WriteString("  }\n")
	b.WriteString("}\n")

	return b.String()
}
