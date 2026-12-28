package proxy

import (
	"context"
	"net"
	"slices"
	"strings"
)

// tunnelHook lets site-specific MITM behaviors plug into the CONNECT
// pipeline without hardwiring host checks into handleTLS. Each hook
// declares which connections it owns and how they differ from the
// default blind pipe:
//
//   - match: whether this hook applies to the host/SNI pair (called on
//     every CONNECT, so keep it allocation-free).
//   - domains: hostnames this hook matches so routing exporters (such as
//     iOS NEProxySettings.matchDomains) never miss hook-only domains.
//   - pinALPN: an ALPN list to offer upstream instead of mirroring the
//     client's offer. Return nil to keep the default behavior.
//   - interceptsH1: whether the established tunnel is served through an
//     HTTP/1.1 intercept loop instead of a plain byte pipe.
//
// Hooks are evaluated in registration order; the first match wins. This
// registry is deliberately compiled-in only: hooks run MITM'd HTTP logic,
// so letting configuration declare them would widen the trust boundary.
type tunnelHook interface {
	match(host, sni string) bool
	domains() []string
	pinALPN() []string
	interceptsH1() bool
	serveH1(s *ProxyServer, client, remote net.Conn, host, clientAddr string, ctx context.Context)
}

// tunnelHooks is the ordered registry of built-in site hooks.
var tunnelHooks = []tunnelHook{
	githubHook{},
}

// HookDomains returns the normalized, deduplicated, sorted list of hostnames
// declared by all built-in site hooks.
func HookDomains() []string {
	seen := make(map[string]struct{})
	for _, h := range tunnelHooks {
		for _, raw := range h.domains() {
			d := strings.ToLower(strings.TrimSpace(strings.TrimSuffix(raw, ".")))
			if d != "" {
				seen[d] = struct{}{}
			}
		}
	}
	out := make([]string, 0, len(seen))
	for d := range seen {
		out = append(out, d)
	}
	slices.Sort(out)
	return out
}

// tunnelHookFor returns the first hook matching host/sni, or nil when
// the connection should take the default pipe path.
func tunnelHookFor(host, sni string) tunnelHook {
	for _, h := range tunnelHooks {
		if h.match(host, sni) {
			return h
		}
	}
	return nil
}

// upstreamALPNOffer is the single production decision for what ALPN list
// goes on the wire to the upstream: mirror the client's offer, unless a
// site hook pins its own (it parses H1 itself, so it must not get h2).
func upstreamALPNOffer(clientProtos []string, host, sni string) []string {
	offer := upstreamOffer(clientProtos)
	if hook := tunnelHookFor(host, sni); hook != nil {
		if pinned := hook.pinALPN(); len(pinned) > 0 {
			offer = pinned
		}
	}
	return offer
}
