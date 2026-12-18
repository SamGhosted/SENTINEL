// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package threatintel

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/vulnprio"
)

// Public sources (no key).
const (
	KEVURL  = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
	EPSSURL = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"
)

// Download fetches one public file, bounded; the error never holds the URL.
func Download(ctx context.Context, c *http.Client, url string, max int64) ([]byte, error) {
	if c == nil {
		c = &http.Client{Timeout: 120 * time.Second}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "ghost-threatintel/1")
	resp, err := c.Do(req)
	if err != nil {
		return nil, errors.New("request failed")
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > max {
		return nil, errors.New("answer too large")
	}
	return b, nil
}

func digest(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }

// FetchKEV downloads and parses the CISA KEV catalogue.
func FetchKEV(ctx context.Context, c *http.Client, url string, now time.Time) (*vulnprio.KEV, Source, error) {
	if url == "" {
		url = KEVURL
	}
	b, err := Download(ctx, c, url, vulnprio.MaxKEVBytes)
	if err != nil {
		return nil, Source{}, fmt.Errorf("KEV: %w", err)
	}
	k, err := vulnprio.ParseKEV(b)
	if err != nil {
		return nil, Source{}, err
	}
	return &k, Source{Name: "CISA KEV", URL: url, Fetched: now.UTC(), Version: k.Version, Count: len(k.Entries), SHA256: digest(b)}, nil
}

// FetchEPSS downloads and parses the FIRST EPSS scores.
func FetchEPSS(ctx context.Context, c *http.Client, url string, now time.Time) (*vulnprio.EPSS, Source, error) {
	if url == "" {
		url = EPSSURL
	}
	b, err := Download(ctx, c, url, vulnprio.MaxEPSSBytes)
	if err != nil {
		return nil, Source{}, fmt.Errorf("EPSS: %w", err)
	}
	e, err := vulnprio.ParseEPSS(b)
	if err != nil {
		return nil, Source{}, err
	}
	return &e, Source{Name: "FIRST EPSS", URL: url, Fetched: now.UTC(), Version: e.Model + " " + e.ScoreDate.Format("2006-01-02"),
		Count: len(e.Scores), SHA256: digest(b)}, nil
}
