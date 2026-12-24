package update

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
)

const maxRedirects = 10

// requireHTTPSURL validates that u is a non-nil HTTPS URL with a non-empty host.
func requireHTTPSURL(u *url.URL) error {
	if u == nil {
		return errors.New("update URL must not be empty")
	}
	if !strings.EqualFold(u.Scheme, "https") {
		return fmt.Errorf("update URL must use https scheme (got %q)", u.Scheme)
	}
	if u.Hostname() == "" {
		return errors.New("update URL must include a host")
	}
	return nil
}

// checkHTTPSRedirect enforces HTTPS on every redirect target while preserving
// Go's standard 10-redirect limit.
func checkHTTPSRedirect(req *http.Request, via []*http.Request) error {
	if len(via) >= maxRedirects {
		return fmt.Errorf("stopped after %d redirects", maxRedirects)
	}
	if err := requireHTTPSURL(req.URL); err != nil {
		return fmt.Errorf("redirect blocked: %w", err)
	}
	return nil
}

// rejectPlaintextDial fails closed if an http.Transport ever attempts a
// cleartext TCP dial instead of DialTLSContext.
func rejectPlaintextDial(_ context.Context, _, addr string) (net.Conn, error) {
	return nil, fmt.Errorf("cleartext HTTP connections are disabled for update transport (target %s)", addr)
}
