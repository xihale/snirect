package proxy

import "testing"

func TestTunnelHookForMatchesGitHubHosts(t *testing.T) {
	for _, c := range []struct{ host, sni string }{
		{"github.com", ""},
		{"github.com", "github.com"},
		{"codeload.github.com", "codeload.github.com"},
		{"example.com", "www.github.com"}, // SNI alone is enough
	} {
		if got := tunnelHookFor(c.host, c.sni); got == nil {
			t.Errorf("tunnelHookFor(%q, %q) = nil, want githubHook", c.host, c.sni)
		}
	}
}

func TestTunnelHookForNonMatchingHosts(t *testing.T) {
	for _, c := range []struct{ host, sni string }{
		{"example.com", ""},
		{"notgithub.com", "notgithub.com"}, // exact-match switch, no suffix hits
		{"", ""},                           // empty SNI falls back to host upstream
	} {
		if got := tunnelHookFor(c.host, c.sni); got != nil {
			t.Errorf("tunnelHookFor(%q, %q) = %T, want nil", c.host, c.sni, got)
		}
	}
}

// TestHookRoutingParityWithLegacyPredicate pins the refactor guarantee:
// wherever the old inline `isGitHubHTTPHost(clientSNI) || isGitHubHTTPHost(host)`
// branch fired, the registry must route through a hook today, and nowhere else.
func TestHookRoutingParityWithLegacyPredicate(t *testing.T) {
	hosts := []string{
		"github.com", "www.github.com", "codeload.github.com",
		"GitHub.COM", // case-insensitive in both paths
		"api.github.com", "notgithub.com", "github.com.evil.io", "example.com", "",
	}
	for _, host := range hosts {
		for _, sni := range []string{host, "", "www.github.com"} {
			legacy := isGitHubHTTPHost(host) || isGitHubHTTPHost(sni)
			got := tunnelHookFor(host, sni) != nil
			if legacy != got {
				t.Errorf("host=%q sni=%q: legacy=%v, hook routed=%v", host, sni, legacy, got)
			}
		}
	}
}

// TestUpstreamALPNOffer exercises the exact function handleTLS feeds into
// connectToRemote: hooks pin http/1.1 for GitHub hosts, everything else
// mirrors the client's offer (h2-capable clients keep negotiating h2).
func TestUpstreamALPNOffer(t *testing.T) {
	h2Client := []string{"h2", "http/1.1"}
	cases := []struct {
		name      string
		protos    []string
		host, sni string
		want      []string
	}{
		{"github pins h1 despite h2 client", h2Client, "github.com", "github.com", []string{"http/1.1"}},
		{"github via sni only", h2Client, "example.com", "codeload.github.com", []string{"http/1.1"}},
		{"non-hook mirrors client", h2Client, "example.com", "example.com", h2Client},
		{"hook with silent client", nil, "github.com", "", []string{"http/1.1"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := upstreamALPNOffer(c.protos, c.host, c.sni)
			if len(got) != len(c.want) || (len(got) > 0 && got[0] != c.want[0]) {
				t.Errorf("upstreamALPNOffer(%v, %q, %q) = %v, want %v", c.protos, c.host, c.sni, got, c.want)
			}
		})
	}
}

func TestGithubHookContract(t *testing.T) {
	h := tunnelHookFor("github.com", "")
	if h == nil {
		t.Fatal("githubHook not registered")
	}
	alpn := h.pinALPN()
	if len(alpn) != 1 || alpn[0] != "http/1.1" {
		t.Errorf("pinALPN() = %v, want [http/1.1]", alpn)
	}
	if !h.interceptsH1() {
		t.Error("interceptsH1() = false, want true")
	}
}

func TestHookDomains(t *testing.T) {
	domains := HookDomains()
	want := []string{"codeload.github.com", "github.com", "www.github.com"}
	if len(domains) != len(want) {
		t.Fatalf("HookDomains() = %v, want %v", domains, want)
	}
	for i, d := range domains {
		if d != want[i] {
			t.Errorf("HookDomains()[%d] = %q, want %q", i, d, want[i])
		}
		if tunnelHookFor(d, "") == nil {
			t.Errorf("HookDomains() returned %q which is not matched by tunnelHookFor", d)
		}
	}
}
