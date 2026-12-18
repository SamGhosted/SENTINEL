// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package advisories

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
)

// Fetcher downloads advisory files out of band (the network-allowed
// updater, like ghostd cve update and ghost-updater); the analysis only
// reads what it saved.
type Fetcher interface {
	Get(ctx context.Context, url string) ([]byte, error)
}

// HTTPFetcher fetches over HTTPS only, bounded, without following a
// redirect to another scheme.
type HTTPFetcher struct {
	Client *http.Client
	Max    int64
}

func (h HTTPFetcher) Get(ctx context.Context, url string) ([]byte, error) {
	if !strings.HasPrefix(url, "https://") {
		return nil, errors.New("advisories: https only")
	}
	c := h.Client
	if c == nil {
		c = &http.Client{CheckRedirect: func(r *http.Request, _ []*http.Request) error {
			if r.URL.Scheme != "https" {
				return errors.New("advisories: redirect away from https refused")
			}
			return nil
		}}
	}
	max := h.Max
	if max == 0 {
		max = MaxDocument
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.Do(req) // #nosec G107 -- https URL of a declared advisory provider
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("advisories: %s: HTTP %d", url, resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, max+1))
	if err != nil || int64(len(b)) > max {
		return nil, errors.New("advisories: document too large or truncated")
	}
	return b, nil
}

// MapFetcher serves documents from memory (tests, offline).
type MapFetcher map[string][]byte

func (m MapFetcher) Get(_ context.Context, url string) ([]byte, error) {
	b, ok := m[url]
	if !ok {
		return nil, fmt.Errorf("advisories: %s not available", url)
	}
	return b, nil
}

// SyncCSAF downloads the documents listed by a provider's directory
// (changes.csv, "<path>","<date>" lines, as CSAF 2.0 §7.1.17 defines) into
// dir, keeping only well-formed CSAF documents. It returns how many were
// saved.
func SyncCSAF(ctx context.Context, f Fetcher, meta ProviderMetadata, dir string, max int) (int, error) {
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return 0, err
	}
	n := 0
	for _, d := range meta.Directories {
		base := strings.TrimRight(d, "/")
		list, err := f.Get(ctx, base+"/changes.csv")
		if err != nil {
			return n, err
		}
		for _, ln := range strings.Split(string(list), "\n") {
			if max > 0 && n >= max {
				return n, nil
			}
			p := strings.Trim(strings.SplitN(ln, ",", 2)[0], `" `)
			if p == "" || strings.Contains(p, "..") || !strings.HasSuffix(p, ".json") {
				continue
			}
			raw, err := f.Get(ctx, base+"/"+p)
			if err != nil {
				continue
			}
			a, err := ParseCSAF(raw)
			if err != nil {
				continue
			}
			name := rule(a.ID) + ".json"
			if err := os.WriteFile(filepath.Join(dir, name), raw, 0o640); err != nil { // #nosec G306 -- public advisories
				return n, err
			}
			n++
		}
	}
	return n, nil
}

// LoadDir reads every CSAF and CERT-FR document of a directory.
func LoadDir(dir string) ([]Advisory, []string, error) {
	files, err := filepath.Glob(filepath.Join(dir, "*.json"))
	if err != nil {
		return nil, nil, err
	}
	var out []Advisory
	var skipped []string
	for _, f := range files {
		b, err := os.ReadFile(f) // #nosec G304 -- operator's advisory directory
		if err != nil {
			return nil, nil, err
		}
		if a, err := ParseCSAF(b); err == nil {
			out = append(out, a)
		} else if a, err := ParseCERTFR(b); err == nil {
			out = append(out, a)
		} else {
			skipped = append(skipped, filepath.Base(f))
		}
	}
	return out, skipped, nil
}
