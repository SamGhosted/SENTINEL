// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package enforce

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/SamGhosted/SENTINEL/ghost/internal/pqtls"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"
)

// Firewall drivers (A3): OPNsense, pfSense, Fortigate, MikroTik. Each one
// works on ONE list dedicated to GHOST on the device (an alias, an address
// group, an address list), never on the client's own rules: the client
// writes once the rule that drops what is in that list. Every driver:
//   - talks to the official API over HTTPS, certificate verified (system
//     roots, or the client's authority file), no redirect, bounded answers;
//   - takes its credentials from the environment, never from the command
//     line, and never writes them in an error;
//   - is idempotent (an address already in the list is not added twice; an
//     address already gone is not an error);
//   - reads the list back after each change and fails if the device does
//     not show the expected state (confirmation, not a hope).
// The bridge keeps the term, the protected addresses and the state file.

// ErrNotConfirmed: the device accepted the change but its list does not
// show it.
var ErrNotConfirmed = errors.New("the device does not show the expected state after the change")

// listNameRE bounds the names of the dedicated lists (they go in URLs).
var listNameRE = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,63}$`)

// Verifier is implemented by a backend that can read its list back.
type Verifier interface {
	// Holds reports whether addr is in the dedicated list.
	Holds(ctx context.Context, addr netip.Addr) (bool, error)
}

// APIConfig is the common configuration of an API driver.
type APIConfig struct {
	Base   string // https://fw.client.example[:port]
	CAFile string // the client's authority (optional: system roots)
	List   string // the dedicated alias, group or address list
	Client *http.Client
}

// apiClient is the HTTP client of a driver.
type apiClient struct {
	base   string
	client *http.Client
	auth   func(*http.Request)
	name   string
}

func newAPIClient(name string, c APIConfig, auth func(*http.Request)) (*apiClient, error) {
	u, err := url.Parse(c.Base)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return nil, fmt.Errorf("enforce: %s: the API address must be https://host[:port] (no credentials, no query)", name)
	}
	if !listNameRE.MatchString(c.List) {
		return nil, fmt.Errorf("enforce: %s: invalid dedicated list name %q", name, c.List)
	}
	client := c.Client
	if client == nil {
		tc := pqtls.Prefer(&tls.Config{MinVersion: tls.VersionTLS12})
		if c.CAFile != "" {
			pem, err := os.ReadFile(c.CAFile) // #nosec G304 -- the bridge's configuration
			if err != nil {
				return nil, fmt.Errorf("enforce: %s: authority file: %w", name, err)
			}
			pool := x509.NewCertPool()
			if !pool.AppendCertsFromPEM(pem) {
				return nil, fmt.Errorf("enforce: %s: no certificate in %s", name, c.CAFile)
			}
			tc.RootCAs = pool
		}
		client = &http.Client{Timeout: 20 * time.Second,
			Transport:     &http.Transport{TLSClientConfig: tc, Proxy: nil, TLSHandshakeTimeout: 10 * time.Second},
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	}
	return &apiClient{base: strings.TrimRight(c.Base, "/"), client: client, auth: auth, name: name}, nil
}

// do sends a request and decodes a JSON answer into out (when not nil). The
// status is returned; an HTTP error is turned into a message without the
// device's answer (it could echo credentials).
func (a *apiClient) do(ctx context.Context, method, path string, body, out any) (int, error) {
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return 0, err
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, a.base+path, rd) // #nosec G704 -- base URL from the bridge's configuration
	if err != nil {
		return 0, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Accept", "application/json")
	a.auth(req)
	resp, err := a.client.Do(req) // #nosec G704 -- base URL from the bridge's configuration
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) || strings.Contains(err.Error(), "Timeout") {
			return 0, fmt.Errorf("%s: no answer in time", a.name)
		}
		return 0, fmt.Errorf("%s unreachable", a.name)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	switch {
	case resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden:
		return resp.StatusCode, fmt.Errorf("%s refused the credentials (status %d): check the API key and its rights", a.name, resp.StatusCode)
	case resp.StatusCode/100 != 2:
		return resp.StatusCode, nil
	}
	if out != nil && len(bytes.TrimSpace(raw)) > 0 {
		if err := json.Unmarshal(raw, out); err != nil {
			return resp.StatusCode, fmt.Errorf("%s: unreadable answer", a.name)
		}
	}
	return resp.StatusCode, nil
}

// singleAddress refuses a prefix that is not one address (drivers block
// addresses, as the bridge does).
func singleAddress(p netip.Prefix) (netip.Addr, error) {
	if !p.IsSingleIP() {
		return netip.Addr{}, errors.New("only single addresses are blocked")
	}
	return p.Addr().Unmap(), nil
}

// refAddr reads a backend reference: the drivers use the address itself,
// so that a lift finds its entry even after the device renumbered it.
func refAddr(ref string) (netip.Addr, error) {
	a, err := netip.ParseAddr(ref)
	if err != nil {
		return netip.Addr{}, errors.New("invalid reference")
	}
	return a.Unmap(), nil
}

// confirmPause is the first pause between two read-backs (tests shorten it).
var confirmPause = 200 * time.Millisecond

// confirm reads the list back until it shows want (a few attempts: some
// devices apply asynchronously), or fails.
func confirm(ctx context.Context, v Verifier, a netip.Addr, want bool) error {
	for i := 0; i < 5; i++ {
		got, err := v.Holds(ctx, a)
		if err != nil {
			return err
		}
		if got == want {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(confirmPause * time.Duration(i+1)):
		}
	}
	return ErrNotConfirmed
}
