// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package cvefeed

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/SamGhosted/SENTINEL/ghost/internal/vuln"
)

// Package is one software package to look up, by OSV ecosystem and name.
type Package struct {
	Ecosystem string
	Name      string
}

// Source answers an OSV-shaped query for one package. The HTTP implementation
// lives in the ghostd command; tests use a fake. Name identifies the feed.
type Source interface {
	Query(ctx context.Context, pkg Package) ([]byte, error)
	Name() string
}

// Stats summarises a build.
type Stats struct {
	Source          string
	PackagesQueried int
	Entries         int
}

// ErrNoData means the feed produced no usable entry: the caller must keep the
// previous data set (no silent regression, D40).
var ErrNoData = errors.New("cvefeed: no vulnerability entry produced; keeping the previous data set")

// Updater builds a ghost.cvedata.v1 data set from a source.
type Updater struct {
	Source     Source
	MaxEntries int // default and ceiling: vuln's own limit
}

// Build queries the source for every package, normalises and merges the
// answers, and returns a validated ghost.cvedata.v1 document. A package that
// fails to fetch or decode is skipped (its error returned in the slice) so one
// bad answer does not lose the rest; ErrNoData is returned when nothing usable
// came back.
func (u Updater) Build(ctx context.Context, pkgs []Package) ([]byte, Stats, []error, error) {
	if u.Source == nil {
		return nil, Stats{}, nil, errors.New("cvefeed: no source")
	}
	limit := u.MaxEntries
	if limit <= 0 || limit > 50000 {
		limit = 50000
	}
	st := Stats{Source: u.Source.Name()}

	type key struct{ id, product string }
	merged := map[key]*vuln.Entry{}
	var order []key
	var softErrs []error

	for _, pkg := range dedupePackages(pkgs) {
		if err := ctx.Err(); err != nil {
			return nil, st, softErrs, err
		}
		raw, err := u.Source.Query(ctx, pkg)
		if err != nil {
			softErrs = append(softErrs, fmt.Errorf("%s/%s: %w", pkg.Ecosystem, pkg.Name, err))
			continue
		}
		doc, err := decodeOSV(raw)
		if err != nil {
			softErrs = append(softErrs, fmt.Errorf("%s/%s: %w", pkg.Ecosystem, pkg.Name, err))
			continue
		}
		st.PackagesQueried++
		for _, e := range normalizeOSV(doc) {
			k := key{e.ID, e.Product}
			cur, ok := merged[k]
			if !ok {
				if len(order) >= limit {
					continue
				}
				c := e
				merged[k] = &c
				order = append(order, k)
				continue
			}
			if e.CVSS > cur.CVSS {
				cur.CVSS = e.CVSS
			}
			cur.Affected = appendBounded(cur.Affected, e.Affected)
			cur.Exact = appendStringsBounded(cur.Exact, e.Exact)
		}
	}

	if len(order) == 0 {
		return nil, st, softErrs, ErrNoData
	}
	sort.Slice(order, func(i, j int) bool {
		if order[i].id != order[j].id {
			return order[i].id < order[j].id
		}
		return order[i].product < order[j].product
	})
	ds := vuln.Dataset{Format: vuln.DataFormat, Entries: make([]vuln.Entry, 0, len(order))}
	for _, k := range order {
		ds.Entries = append(ds.Entries, *merged[k])
	}
	raw, err := json.MarshalIndent(ds, "", "  ")
	if err != nil {
		return nil, st, softErrs, err
	}
	// Validate exactly as the engine will read it: a data set we cannot parse
	// is never written.
	if _, err := vuln.ParseDataset(raw); err != nil {
		return nil, st, softErrs, fmt.Errorf("cvefeed: built an invalid data set: %w", err)
	}
	st.Entries = len(ds.Entries)
	return raw, st, softErrs, nil
}

func dedupePackages(pkgs []Package) []Package {
	seen := map[Package]bool{}
	var out []Package
	for _, p := range pkgs {
		p.Ecosystem = strings.TrimSpace(p.Ecosystem)
		p.Name = strings.TrimSpace(p.Name)
		if p.Name == "" || seen[p] {
			continue
		}
		seen[p] = true
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Ecosystem != out[j].Ecosystem {
			return out[i].Ecosystem < out[j].Ecosystem
		}
		return out[i].Name < out[j].Name
	})
	return out
}
