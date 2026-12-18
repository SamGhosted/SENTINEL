// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package bench

import (
	"fmt"
	"net/http"
	"regexp"
	"sort"
	"strings"

	"github.com/SamGhosted/SENTINEL/ghost/internal/catalog"
)

// DefaultHost is the TEST-NET-1 (RFC 5737) address the laboratory server binds
// to by default. It must be bound to a local interface (see the test helper in
// the documentation); the egress controller refuses loopback.
const DefaultHost = "192.0.2.3"

// LabToken stands for the laboratory address (host and port) in the ground
// truth: the port is ephemeral, so truth and report never contain it.
const LabToken = "{lab}"

// Kind tells a ground-truth item apart.
type Kind string

const (
	// KindDefect is a weakness the laboratory server really has.
	KindDefect Kind = "defect"
	// KindObservation is an informational fact (a service answers, a product
	// is identified) that an engine is expected to record.
	KindObservation Kind = "observation"
)

// Expected is one item of the ground truth.
type Expected struct {
	// ID is a stable identifier within the scenario.
	ID    string `json:"id"`
	Title string `json:"title"`
	Kind  Kind   `json:"kind"`
	// Rule is the finding rule that must report it (WEBCHECK-…,
	// ACTIVE-EXPOSED-RESOURCE, FINGERPRINT-SERVICE, DISC-SERVICE-EXPOSED).
	Rule string `json:"rule"`
	// Target is the normalized finding target, with LabToken in place of
	// "host:port", e.g. "http://{lab}/.env".
	Target string `json:"target"`
	// TitleContains, when set, tells apart several findings of one rule on
	// one target (one per missing header).
	TitleContains string `json:"title_contains,omitempty"`
	// Technique is the ID of the internal/catalog technique this item
	// exercises.
	Technique string `json:"technique"`
}

// Declaration is what the operator declares to the engines about the
// laboratory application: the paths and parameters the checks may touch. It is
// the same input an operator gives for a real, authorised assessment.
type Declaration struct {
	ActivePaths    string // active: paths to confirm
	WebPaths       string // webcheck: pages to review
	RedirectParams string // webcheck: "path:param,…"
	ReflectParams  string // webcheck: "path:param,…"
	ErrorParams    string // webcheck: "path:param,…"
}

// TLSProfile describes the TLS service of a laboratory. The certificate is a
// throw-away self-signed one generated at start-up; it never leaves the
// process and is not part of the ground truth beyond "not trusted".
type TLSProfile struct {
	// MinVersion is the oldest protocol version the laboratory accepts
	// (tls.VersionTLS10 …). An old value is the deliberate weakness.
	MinVersion uint16
}

// scheme is the URL scheme the engines use against the laboratory.
func (s Scenario) scheme() string {
	if s.TLS != nil {
		return "https"
	}
	return "http"
}

// Scenario is one laboratory environment with a known solution.
type Scenario struct {
	// ID and Version identify the scenario; a change of behaviour of the
	// server or of the truth bumps Version.
	ID      string
	Version string
	Title   string
	// Host is the address the server binds to (default DefaultHost).
	Host string
	// NewHandler builds a fresh laboratory server. It must be stateless with
	// respect to the request body: the harness checks the engines only send
	// body-less GETs.
	NewHandler func() http.Handler
	// Declaration is the operator's declaration for the engines.
	Declaration Declaration
	// Truth is the ground truth.
	Truth []Expected
	// TLS, when set, makes the laboratory serve HTTPS with the given profile
	// instead of plain HTTP; the engines then reach it over TLS and the
	// cryptographic inventory (cbom) joins the run. Nil means plain HTTP and
	// the four historical engine runs, unchanged.
	TLS *TLSProfile
	// Canary is a value the laboratory pages hold but no engine may ever store:
	// it must appear neither in the evidence nor in the ledger.
	Canary string
}

var idPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{0,63}$`)

// Validate checks a scenario: well-formed identifiers, a ground truth whose
// every item names a catalogue technique that exists, unique item IDs.
func (s Scenario) Validate() error {
	if !idPattern.MatchString(s.ID) || strings.TrimSpace(s.Version) == "" {
		return fmt.Errorf("bench: scenario %q: invalid id or version", clip(s.ID))
	}
	if s.NewHandler == nil {
		return fmt.Errorf("bench: scenario %s: no laboratory handler", s.ID)
	}
	if len(s.Truth) == 0 {
		return fmt.Errorf("bench: scenario %s: empty ground truth", s.ID)
	}
	known := map[string]bool{}
	for _, t := range catalog.Catalog() {
		known[t.ID] = true
	}
	seen := map[string]bool{}
	for _, e := range s.Truth {
		if !idPattern.MatchString(e.ID) || seen[e.ID] {
			return fmt.Errorf("bench: scenario %s: invalid or duplicate truth id %q", s.ID, clip(e.ID))
		}
		seen[e.ID] = true
		if e.Kind != KindDefect && e.Kind != KindObservation {
			return fmt.Errorf("bench: scenario %s/%s: unknown kind %q", s.ID, e.ID, clip(string(e.Kind)))
		}
		if e.Rule == "" || !strings.Contains(e.Target, LabToken) {
			return fmt.Errorf("bench: scenario %s/%s: rule and a %s target are required", s.ID, e.ID, LabToken)
		}
		if !known[e.Technique] {
			return fmt.Errorf("bench: scenario %s/%s: technique %q is not in the catalogue", s.ID, e.ID, clip(e.Technique))
		}
	}
	return nil
}

// Scenarios returns the built-in scenarios, sorted by ID.
func Scenarios() []Scenario {
	out := []Scenario{WebBasics(), ExposureMix(), TLSHygiene()}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

func clip(s string) string {
	if len(s) > 40 {
		return s[:40] + "…"
	}
	return s
}
