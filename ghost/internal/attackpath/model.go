// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package attackpath

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"sort"
	"strings"

	"github.com/SamGhosted/SENTINEL/ghost/internal/finding"
	"github.com/SamGhosted/SENTINEL/ghost/internal/idgraph"
)

// InputFormat identifies the input document.
const InputFormat = "ghost.attackpath.input.v1"

// Ceilings, whatever the input. They bound memory and running time.
const (
	maxInputBytes   = 41 << 20 // a finding set (8 MiB) and an idgraph export (32 MiB) plus bindings
	maxBindings     = 200
	maxScenarios    = 500
	maxPathSteps    = 12 // longer escalation chains are not reported as hypotheses
	maxHostBytes    = 255
	maxPrincipalLen = 200
)

// Binding says which identity runs on a host: the client's own statement,
// the only link between the two sources. An exposure finding on Host is
// treated as a possible first step toward whatever Principal can reach in the
// graph. Without a binding, nothing is composed.
type Binding struct {
	Host      string `json:"host"`
	Principal string `json:"principal"`
}

// Input is the analysis input. Findings and IDGraph are the documents of
// their own packages, re-validated by those packages' parsers.
type Input struct {
	Format   string          `json:"format"`
	Findings json.RawMessage `json:"findings"`
	IDGraph  json.RawMessage `json:"idgraph"`
	Bindings []Binding       `json:"bindings"`
}

// Parsed is a validated input.
type Parsed struct {
	Findings finding.Set
	Graph    idgraph.Export
	Bindings []Binding // normalized, sorted, unique
}

// Parse decodes and validates an input. It rejects anything malformed, over
// a ceiling or inconsistent (unknown field, trailing data, a finding set or
// graph that fails its own validation, a binding to an unknown principal):
// the analysis only ever runs on a well-formed input.
func Parse(data []byte) (Parsed, error) {
	var p Parsed
	if len(data) == 0 || len(data) > maxInputBytes {
		return p, errors.New("attackpath: input is empty or too large")
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var in Input
	if err := dec.Decode(&in); err != nil {
		return p, fmt.Errorf("attackpath: cannot parse input: %w", err)
	}
	if dec.More() {
		return p, errors.New("attackpath: trailing data after the input")
	}
	if in.Format != InputFormat {
		return p, fmt.Errorf("attackpath: unexpected format %q", clip(in.Format))
	}
	if len(in.Findings) == 0 || len(in.IDGraph) == 0 {
		return p, errors.New("attackpath: both findings and idgraph are required")
	}
	if len(in.Bindings) > maxBindings {
		return p, fmt.Errorf("attackpath: more than %d bindings", maxBindings)
	}
	var err error
	if p.Findings, err = finding.ParseSet(in.Findings); err != nil {
		return p, fmt.Errorf("attackpath: findings: %w", err)
	}
	if p.Graph, err = idgraph.ParseExport(in.IDGraph); err != nil {
		return p, fmt.Errorf("attackpath: idgraph: %w", err)
	}
	principals := map[string]bool{}
	for _, pr := range p.Graph.Principals {
		principals[pr.ID] = true
	}
	seen := map[Binding]bool{}
	for i, b := range in.Bindings {
		h := normalizeHost(b.Host)
		if h == "" || len(h) > maxHostBytes || !printable(h) {
			return p, fmt.Errorf("attackpath: binding %d has an invalid host", i)
		}
		if b.Principal == "" || len(b.Principal) > maxPrincipalLen || !principals[b.Principal] {
			return p, fmt.Errorf("attackpath: binding %d refers to an unknown principal %q", i, clip(b.Principal))
		}
		nb := Binding{Host: h, Principal: b.Principal}
		if !seen[nb] {
			seen[nb] = true
			p.Bindings = append(p.Bindings, nb)
		}
	}
	sort.Slice(p.Bindings, func(i, j int) bool {
		if p.Bindings[i].Host != p.Bindings[j].Host {
			return p.Bindings[i].Host < p.Bindings[j].Host
		}
		return p.Bindings[i].Principal < p.Bindings[j].Principal
	})
	return p, nil
}

// hostOf extracts the host of a finding target as the engines write it:
// "scheme://host:port/path", "name@address:port", "address:port/tcp",
// "[v6]:port", a bare name or address.
func hostOf(target string) string {
	t := target
	if strings.Contains(t, "://") {
		u, err := url.Parse(t)
		if err != nil {
			return ""
		}
		return normalizeHost(u.Hostname())
	}
	if i := strings.LastIndex(t, "@"); i >= 0 {
		t = t[i+1:]
	}
	if i := strings.IndexAny(t, "/?#"); i >= 0 {
		t = t[:i]
	}
	if strings.HasPrefix(t, "[") {
		if i := strings.Index(t, "]"); i >= 0 {
			return normalizeHost(t[1:i])
		}
		return ""
	}
	if ap, err := netip.ParseAddrPort(t); err == nil {
		return normalizeHost(ap.Addr().String())
	}
	if i := strings.LastIndex(t, ":"); i >= 0 && strings.Count(t, ":") == 1 {
		t = t[:i]
	}
	return normalizeHost(t)
}

// normalizeHost lower-cases a name and writes an address in its canonical
// form, so the same host has one spelling.
func normalizeHost(h string) string {
	h = strings.ToLower(strings.TrimSpace(strings.Trim(h, "[]")))
	if a, err := netip.ParseAddr(h); err == nil {
		return a.Unmap().String()
	}
	return h
}

func printable(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] <= ' ' || s[i] >= 0x7f {
			return false
		}
	}
	return true
}

func clip(s string) string {
	if len(s) > 40 {
		return strings.ToValidUTF8(s[:40], "") + "…"
	}
	return s
}
