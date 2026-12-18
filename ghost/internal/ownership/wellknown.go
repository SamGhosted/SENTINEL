// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package ownership

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"github.com/SamGhosted/SENTINEL/ghost/internal/pqtls"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
)

const (
	// WellKnownPath is where the token file must be served.
	WellKnownPath = "/.well-known/ghost-verification"

	defaultMaxBody   = 4096
	maxHeaderBytes   = 16 << 10
	maxRedirectHops  = 3
	defaultHTTPLimit = 10 * time.Second
)

// WellKnownVerifier proves ownership of a website by a token served over HTTPS
// at https://<host>/.well-known/ghost-verification. The body must consist of
// lines (at most MaxBytes in total), one of which is the token, optionally
// prefixed by TokenPrefix.
//
// The verifier builds its own HTTP transport for every verification, so that
// no caller can weaken it:
//   - HTTPS only, certificate verified (TLS 1.2 minimum), never a proxy;
//   - every connection, including after a redirect, is checked against the
//     address actually connected to (dialControl): private, loopback,
//     link-local, multicast, reserved and cloud metadata addresses are
//     refused, which also defeats DNS rebinding;
//   - redirects are followed only to the same scheme, host and port;
//   - the whole exchange, body included, is bounded in time and size.
type WellKnownVerifier struct {
	RootCAs  *x509.CertPool // trusted roots; the system pool if nil
	Validity time.Duration  // DefaultValidity if zero
	Timeout  time.Duration  // whole-request timeout, body included; 10s if zero
	MaxBytes int64          // maximum response body size; 4096 if zero
	Now      func() time.Time

	// Test hooks. allowAddr replaces publicAddr; dialAddr, if set, is the
	// address dialled instead of the URL's host (TLS still checks the URL's
	// host name). Neither is reachable from outside the package.
	allowAddr func(netip.Addr) bool
	dialAddr  string
}

func (v *WellKnownVerifier) transport(timeout time.Duration) *http.Transport {
	dialer := &net.Dialer{
		Timeout: timeout,
		Control: dialControl(v.allowAddr),
	}
	return &http.Transport{
		Proxy: nil, // a proxy would connect on our behalf, bypassing dialControl
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if v.dialAddr != "" {
				addr = v.dialAddr
			}
			return dialer.DialContext(ctx, network, addr)
		},
		TLSClientConfig:        pqtls.Prefer(&tls.Config{RootCAs: v.RootCAs, MinVersion: tls.VersionTLS12}),
		TLSHandshakeTimeout:    timeout,
		ResponseHeaderTimeout:  timeout,
		MaxResponseHeaderBytes: maxHeaderBytes,
		DisableKeepAlives:      true,
		DisableCompression:     true,
	}
}

func (v *WellKnownVerifier) Verify(ctx context.Context, asset model.Asset, token string) (model.OwnershipProof, error) {
	const method = model.ProofWellKnown
	if err := checkToken(token); err != nil {
		return failed(asset, method, token, err)
	}
	if asset.Kind != model.AssetWebsite {
		return failed(asset, method, token, ErrWrongAssetKind)
	}
	target, err := wellKnownURL(asset.Identifier)
	if err != nil {
		return failed(asset, method, token, err)
	}

	timeout := v.Timeout
	if timeout <= 0 {
		timeout = defaultHTTPLimit
	}
	maxBytes := v.MaxBytes
	if maxBytes <= 0 {
		maxBytes = defaultMaxBody
	}
	tr := v.transport(timeout)
	defer tr.CloseIdleConnections()
	client := &http.Client{
		Transport: tr,
		Timeout:   timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) > maxRedirectHops {
				return ErrTooManyRedirects
			}
			if req.URL.Scheme != "https" {
				return ErrInsecureScheme
			}
			if !sameOrigin(req.URL, via[0].URL) {
				return ErrCrossHostRedirect
			}
			return nil
		},
	}

	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return failed(asset, method, token, err)
	}
	resp, err := client.Do(req)
	if err != nil {
		return failed(asset, method, token, fmt.Errorf("ownership: fetching %s: %w", target, err))
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return failed(asset, method, token, fmt.Errorf("%w: %d", ErrUnexpectedStatus, resp.StatusCode))
	}
	if resp.ContentLength > maxBytes {
		return failed(asset, method, token, ErrResponseTooLarge)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	if err != nil {
		return failed(asset, method, token, fmt.Errorf("ownership: reading response: %w", err))
	}
	if int64(len(body)) > maxBytes {
		return failed(asset, method, token, ErrResponseTooLarge)
	}
	if !bodyHasToken(body, token) {
		return failed(asset, method, token, ErrTokenNotFound)
	}
	return succeeded(asset, method, token, clock(v.Now), v.Validity), nil
}

// bodyHasToken reports whether one line of body matches the token (see
// matchToken). Every line is compared, so the time taken does not depend on
// where, or whether, the token appears.
func bodyHasToken(body []byte, token string) bool {
	found := 0
	for _, line := range strings.Split(string(body), "\n") {
		if matchToken(line, token) {
			found = 1
		}
	}
	return found == 1
}

// sameOrigin reports whether a and b have the same scheme, host and effective
// port. Hosts are compared case-insensitively, ignoring a trailing dot.
func sameOrigin(a, b *url.URL) bool {
	host := func(u *url.URL) string { return strings.TrimSuffix(strings.ToLower(u.Hostname()), ".") }
	port := func(u *url.URL) string {
		if p := u.Port(); p != "" {
			return p
		}
		if u.Scheme == "https" {
			return "443"
		}
		return ""
	}
	return a.Scheme == b.Scheme && host(a) == host(b) && port(a) == port(b)
}

// wellKnownURL builds the verification URL from an asset identifier given as a
// bare host[:port] or an https URL. Plain http, credentials and IP literals are
// refused; any path in the identifier is ignored.
func wellKnownURL(identifier string) (string, error) {
	identifier = strings.TrimSpace(identifier)
	hostport := identifier
	if strings.Contains(identifier, "://") {
		u, err := url.Parse(identifier)
		if err != nil || u.Host == "" {
			return "", ErrInvalidIdentity
		}
		if u.Scheme != "https" {
			return "", ErrInsecureScheme
		}
		if u.User != nil {
			return "", ErrInvalidIdentity
		}
		hostport = u.Host
	} else if strings.ContainsAny(identifier, "/?#@") {
		return "", ErrInvalidIdentity
	}
	host, port := hostport, ""
	if h, p, err := net.SplitHostPort(hostport); err == nil {
		host, port = h, p
		if n, err := parsePort(p); err != nil || n == 0 {
			return "", ErrInvalidIdentity
		}
	}
	host, err := normalizeHostname(host)
	if err != nil {
		return "", err
	}
	if port != "" {
		host = net.JoinHostPort(host, port)
	}
	return (&url.URL{Scheme: "https", Host: host, Path: WellKnownPath}).String(), nil
}

func parsePort(s string) (int, error) {
	n := 0
	if s == "" || len(s) > 5 {
		return 0, ErrInvalidIdentity
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return 0, ErrInvalidIdentity
		}
		n = n*10 + int(r-'0')
	}
	if n > 65535 {
		return 0, ErrInvalidIdentity
	}
	return n, nil
}
