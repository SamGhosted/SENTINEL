// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package surface

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/trust"
)

// CT lists the names of the certificates logged for a domain
// (Certificate Transparency, internal/trust).
type CT struct{ Client *trust.CTClient }

// Name implements SubdomainSource.
func (CT) Name() string { return "transparence des certificats" }

// Subdomains implements SubdomainSource.
func (c CT) Subdomains(ctx context.Context, domain string) ([]string, error) {
	entries, err := c.Client.Search(ctx, domain)
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	var out []string
	for _, e := range entries {
		for _, n := range append(strings.Split(e.Names, "\n"), e.CN) {
			if n = clean(n); n != "" && !seen[n] {
				seen[n] = true
				out = append(out, n)
			}
		}
	}
	return out, nil
}

// EnvHIBPKey holds the Have I Been Pwned API key (a secret, given by the
// administrator; the domain must be verified on HIBP's side too).
const EnvHIBPKey = "GHOST_SURFACE_HIBP_KEY"

// HIBP reads the breached addresses of a verified domain from the Have I
// Been Pwned API (v3, domain search). It never receives nor keeps a
// password: only which address is in which breach, and the breach date.
type HIBP struct {
	Base   string // default https://haveibeenpwned.com/api/v3
	Key    string
	Client *http.Client
	dates  map[string]time.Time
}

// NewHIBP checks the key.
func NewHIBP(key string) (*HIBP, error) {
	if len(key) < 16 || strings.ContainsAny(key, " \r\n") {
		return nil, errors.New("surface: invalid HIBP API key")
	}
	return &HIBP{Base: "https://haveibeenpwned.com/api/v3", Key: key,
		Client: &http.Client{Timeout: 30 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}, nil
}

func (h *HIBP) get(ctx context.Context, path string, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(h.Base, "/")+path, nil)
	if err != nil {
		return err
	}
	req.Header.Set("hibp-api-key", h.Key)
	req.Header.Set("User-Agent", "GHOST-surface")
	resp, err := h.Client.Do(req)
	if err != nil {
		return errors.New("HIBP unreachable")
	}
	defer func() { _ = resp.Body.Close() }()
	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusNotFound:
		return nil // no breach
	case http.StatusUnauthorized, http.StatusForbidden:
		return errors.New("HIBP refused the key, or the domain is not verified there")
	default:
		return fmt.Errorf("HIBP answered %d", resp.StatusCode)
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 32<<20)).Decode(out)
}

// Breaches implements LeakSource.
func (h *HIBP) Breaches(ctx context.Context, domain string) ([]Breach, error) {
	if h.dates == nil {
		var list []struct {
			Name       string `json:"Name"`
			BreachDate string `json:"BreachDate"`
		}
		if err := h.get(ctx, "/breaches", &list); err != nil {
			return nil, err
		}
		h.dates = map[string]time.Time{}
		for _, b := range list {
			if t, err := time.Parse("2006-01-02", b.BreachDate); err == nil {
				h.dates[b.Name] = t
			}
		}
	}
	var byAlias map[string][]string
	if err := h.get(ctx, "/breacheddomain/"+url.PathEscape(domain), &byAlias); err != nil {
		return nil, err
	}
	var out []Breach
	for alias, names := range byAlias {
		if alias == "" || strings.ContainsAny(alias, "@ ") {
			continue
		}
		for _, n := range names {
			if len(n) > 128 {
				continue
			}
			out = append(out, Breach{Email: strings.ToLower(alias) + "@" + domain, Name: n, Date: h.dates[n]})
		}
	}
	return out, nil
}
