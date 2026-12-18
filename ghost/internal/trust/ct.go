// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package trust

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"
)

// CTEntry is one certificate logged in Certificate Transparency.
type CTEntry struct {
	ID        int64     `json:"id"`
	Issuer    string    `json:"issuer_name"`
	Names     string    `json:"name_value"` // newline-separated
	CN        string    `json:"common_name"`
	NotBefore time.Time `json:"not_before"`
	NotAfter  time.Time `json:"not_after"`
	Serial    string    `json:"serial_number"`
	Logged    time.Time `json:"entry_timestamp"`
}

// crt.sh writes times without a zone ("2026-11-20T08:13:41"): UTC.
type ctTime struct{ time.Time }

func (t *ctTime) UnmarshalJSON(b []byte) error {
	s := strings.Trim(string(b), `"`)
	if s == "" || s == "null" {
		return nil
	}
	for _, f := range []string{time.RFC3339Nano, "2006-01-02T15:04:05.999", "2006-01-02T15:04:05"} {
		if v, err := time.Parse(f, s); err == nil {
			t.Time = v.UTC()
			return nil
		}
	}
	return fmt.Errorf("ct: time %q", s)
}

type rawEntry struct {
	ID        int64  `json:"id"`
	Issuer    string `json:"issuer_name"`
	Names     string `json:"name_value"`
	CN        string `json:"common_name"`
	NotBefore ctTime `json:"not_before"`
	NotAfter  ctTime `json:"not_after"`
	Serial    string `json:"serial_number"`
	Logged    ctTime `json:"entry_timestamp"`
}

// CTClient queries a Certificate Transparency search service.
type CTClient struct {
	Base   string // default https://crt.sh/
	Client *http.Client
}

// Search returns the certificates logged for a domain and its sub-domains.
// A failure is an error, never an empty list: "nothing found" must not be
// confused with "the service did not answer".
func (c *CTClient) Search(ctx context.Context, domain string) ([]CTEntry, error) {
	domain = strings.ToLower(strings.TrimSpace(domain))
	if strings.Count(domain, ".") < 1 || strings.ContainsAny(domain, "%/?& ") {
		return nil, errors.New("ct: a registered domain is expected")
	}
	base := c.Base
	if base == "" {
		base = "https://crt.sh/"
	}
	hc := c.Client
	if hc == nil {
		hc = &http.Client{Timeout: 60 * time.Second}
	}
	u := base + "?" + url.Values{"q": {"%." + domain}, "output": {"json"}, "exclude": {"expired"}}.Encode()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	req.Header.Set("Accept", "application/json")
	resp, err := hc.Do(req)
	if err != nil {
		return nil, fmt.Errorf("ct: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("ct: service answered %d", resp.StatusCode)
	}
	var raw []rawEntry
	if err := json.NewDecoder(io.LimitReader(resp.Body, 64<<20)).Decode(&raw); err != nil {
		return nil, fmt.Errorf("ct: unreadable answer: %w", err)
	}
	out := make([]CTEntry, 0, len(raw))
	seen := map[string]bool{}
	for _, r := range raw {
		key := strings.ToLower(r.Serial) + "|" + r.Issuer
		if seen[key] { // precertificate and certificate are both logged
			continue
		}
		seen[key] = true
		out = append(out, CTEntry{ID: r.ID, Issuer: r.Issuer, Names: r.Names, CN: r.CN, NotBefore: r.NotBefore.Time,
			NotAfter: r.NotAfter.Time, Serial: strings.ToLower(r.Serial), Logged: r.Logged.Time})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].NotBefore.After(out[j].NotBefore) })
	return out, nil
}

// CTPolicy is what the organisation expects.
type CTPolicy struct {
	// Issuers: fragments of the authorities the organisation uses
	// ("Let's Encrypt", "Sectigo"…). Any other issuer is an alert.
	Issuers []string `json:"issuers"`
	// AllowWildcard: wildcard certificates are expected.
	AllowWildcard bool `json:"allow_wildcard"`
}

// CTAlert is a certificate worth a look.
type CTAlert struct {
	Entry CTEntry `json:"entry"`
	Level Level   `json:"level"`
	Why   string  `json:"why"`
}

// Review compares the logged certificates with the policy and with the
// serials already seen (known); it returns the alerts and the new known set.
func Review(entries []CTEntry, p CTPolicy, known map[string]bool) ([]CTAlert, map[string]bool) {
	next := map[string]bool{}
	for k := range known {
		next[k] = true
	}
	var out []CTAlert
	for _, e := range entries {
		key := e.Serial + "|" + e.Issuer
		isNew := !known[key]
		next[key] = true
		issuerOK := len(p.Issuers) == 0
		for _, i := range p.Issuers {
			if strings.Contains(strings.ToLower(e.Issuer), strings.ToLower(i)) {
				issuerOK = true
			}
		}
		switch {
		case !issuerOK:
			out = append(out, CTAlert{e, High, "émis par une autorité non prévue : " + e.Issuer})
		case !p.AllowWildcard && strings.Contains(e.Names, "*."):
			out = append(out, CTAlert{e, Medium, "certificat générique (*.) non prévu"})
		case isNew && len(known) > 0:
			out = append(out, CTAlert{e, Info, "nouveau certificat depuis la dernière surveillance"})
		}
	}
	return out, next
}
