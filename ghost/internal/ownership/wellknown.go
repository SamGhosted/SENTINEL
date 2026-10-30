package ownership

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
)

const (
	// WellKnownPath is where the token file must be served.
	WellKnownPath = "/.well-known/ghost-verification"

	defaultMaxBody   = 4096
	maxRedirectHops  = 3
	defaultHTTPLimit = 10 * time.Second
)

// WellKnownVerifier proves ownership of a website by a token served over HTTPS
// at https://<host>/.well-known/ghost-verification.
//
// Only HTTPS is accepted, the response size is capped, and redirects are
// followed only within the same host (and port) over HTTPS.
type WellKnownVerifier struct {
	Client   *http.Client  // injectable (tests); a plain client with Timeout if nil. It is copied, never mutated.
	Validity time.Duration // DefaultValidity if zero
	Timeout  time.Duration // whole-request timeout; 10s if zero
	MaxBytes int64         // maximum response body size; 4096 if zero
	Now      func() time.Time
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
	var client http.Client
	if v.Client != nil {
		client = *v.Client
	}
	client.Timeout = timeout
	client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if len(via) > maxRedirectHops {
			return ErrTooManyRedirects
		}
		if req.URL.Scheme != "https" {
			return ErrInsecureScheme
		}
		if !strings.EqualFold(req.URL.Host, via[0].URL.Host) {
			return ErrCrossHostRedirect
		}
		return nil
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
	if !strings.Contains(string(body), token) {
		return failed(asset, method, token, ErrTokenNotFound)
	}
	return succeeded(asset, method, token, clock(v.Now), v.Validity), nil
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
