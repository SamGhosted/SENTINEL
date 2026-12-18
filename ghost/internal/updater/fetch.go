// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package updater

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// DirFetcher reads <Dir>/<base>.json: removable media brought to an
// isolated network, or a local stub in tests. The file is still verified
// like a download.
type DirFetcher struct{ Dir string }

// Name implements Fetcher.
func (d DirFetcher) Name() string { return "dir:" + filepath.Base(d.Dir) }

// Fetch implements Fetcher.
func (d DirFetcher) Fetch(_ context.Context, base string) ([]byte, error) {
	if !BaseRE.MatchString(base) {
		return nil, errors.New("updater: invalid base name")
	}
	p := filepath.Join(d.Dir, base+".json")
	fi, err := os.Stat(p)
	if errors.Is(err, os.ErrNotExist) {
		return nil, ErrNotPublished
	}
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() || fi.Size() > MaxEnvelopeBytes {
		return nil, errors.New("updater: not a regular file, or too large")
	}
	return os.ReadFile(p) // #nosec G304 -- a validated base name in the chosen directory
}

// HTTPFetcher downloads <Base>/<base>.json from the publisher's mirror
// (SaaS mode). https only; no redirect is followed; the body is bounded;
// the content is verified like any other source (the mirror is not
// trusted, the signature is).
type HTTPFetcher struct {
	Base   string // https://updates.example/ghost/bases
	Client *http.Client
}

// NewHTTPFetcher checks the mirror address.
func NewHTTPFetcher(base string) (*HTTPFetcher, error) {
	u, err := url.Parse(base)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return nil, errors.New("updater: the mirror must be an https URL without credentials or query")
	}
	c := &http.Client{Timeout: 10 * time.Minute, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return &HTTPFetcher{Base: strings.TrimRight(base, "/"), Client: c}, nil
}

// Name implements Fetcher.
func (h *HTTPFetcher) Name() string { return "mirror:" + h.Base }

// Fetch implements Fetcher.
func (h *HTTPFetcher) Fetch(ctx context.Context, base string) ([]byte, error) {
	if !BaseRE.MatchString(base) {
		return nil, errors.New("updater: invalid base name")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, h.Base+"/"+base+".json", nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "ghost-updater")
	resp, err := h.Client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("updater: mirror unreachable: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	switch {
	case resp.StatusCode == http.StatusNotFound:
		return nil, ErrNotPublished
	case resp.StatusCode != http.StatusOK:
		return nil, fmt.Errorf("updater: mirror answered %d", resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, MaxEnvelopeBytes+1))
	if err != nil {
		return nil, err
	}
	if len(b) > MaxEnvelopeBytes {
		return nil, errors.New("updater: download larger than the bound")
	}
	return b, nil
}
