// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package investigate

import (
	"encoding/json"
	"time"
)

// ReportFormat identifies the evidence format.
const ReportFormat = "ghost.investigate.v1"

// PathResult is what one GET to one path characterised, or the
// connection-level reason it could not be characterised. It keeps only facts
// needed to triage and reproduce the observation: never the response body,
// never the bytes a marker matched, only that it matched (see probe.go).
type PathResult struct {
	Path string `json:"path"`
	// Reachable is true once an HTTP response was parsed, whatever its status.
	Reachable bool `json:"reachable"`
	// Status is the HTTP status code; zero when no response was read.
	Status int `json:"status,omitempty"`
	// ContentType and ContentLength are the response's own header values,
	// copied verbatim (bounded, sanitised): what the service claimed, not
	// re-derived or trusted.
	ContentType   string `json:"content_type,omitempty"`
	ContentLength string `json:"content_length,omitempty"`
	// BytesInspected is how many bytes of the body were read and matched
	// (at most maxExcerptBytes); the bytes themselves are not kept.
	BytesInspected int `json:"bytes_inspected,omitempty"`
	// ExcerptSHA256 is a fingerprint of the inspected excerpt: it lets a later
	// run prove it saw the same bytes without those bytes being retained.
	ExcerptSHA256 string `json:"excerpt_sha256,omitempty"`
	// Matched is the sorted labels of the declared markers found in the
	// excerpt. Empty means the path answered but matched nothing declared.
	Matched []string `json:"matched,omitempty"`
	// Error is the connection-level reason no response (or no complete
	// excerpt) was read; empty on a clean read.
	Error string `json:"error,omitempty"`
}

// AddressResult is every path characterised on one address and port.
type AddressResult struct {
	Address string       `json:"address"`
	Port    int          `json:"port"`
	Paths   []PathResult `json:"paths"`
}

// Stats are the counts of the run.
type Stats struct {
	Addresses int `json:"addresses"`
	Attempts  int `json:"attempts"`
	Responded int `json:"responded"`
	// Matched counts the paths where at least one declared marker was found:
	// the confirmed observations this execution's findings are built from.
	Matched int `json:"matched"`
}

// Report is the evidence of one execution. The same network and the same
// request give the same bytes (§13): lists are produced in a fixed order and
// the clock is injected.
type Report struct {
	Format      string `json:"format"`
	Engine      string `json:"engine"`
	Version     string `json:"version"`
	Level       string `json:"level"`
	GeneratedAt string `json:"generated_at"`
	Target      string `json:"target"`
	Scheme      string `json:"scheme"`
	Host        string `json:"host"`
	Method      string `json:"method"`
	Ports       []int  `json:"ports"`
	RateLimit   int    `json:"rate_limit_per_second"`
	// SignaturesDeclared is the sorted labels the operator declared. The
	// marker values live only in the request (and its digest), not here: the
	// evidence records which named markers were searched for, not the markers
	// themselves.
	SignaturesDeclared []string `json:"signatures_declared"`
	// Complete is always true: a run that could not finish produces no report
	// at all (fail closed, Engine.Execute returns an error instead).
	Complete  bool            `json:"complete"`
	Stats     Stats           `json:"stats"`
	Addresses []AddressResult `json:"addresses"`
	Limits    []string        `json:"limits"`
}

// Marshal encodes the report deterministically.
func (r Report) Marshal() ([]byte, error) { return json.MarshalIndent(r, "", "  ") }

func buildReport(now time.Time, target, scheme, host string, ports []int, rate int, sigs []Signature, addrs []AddressResult, st Stats) Report {
	if addrs == nil {
		addrs = []AddressResult{}
	}
	labels := make([]string, len(sigs))
	for i, s := range sigs {
		labels[i] = s.Label // already sorted by Label in parseSignatures
	}
	limits := []string{
		"a declared marker found in the body is the only confirmed observation; a path that answers but matches nothing is recorded, not reported as a finding",
		"at most 8 KiB of the body is read; the raw content is never stored, only the matched labels and a fingerprint of the excerpt",
		"a redirect or an authentication challenge is not followed or attempted: this engine characterises what already answers, it does not try to get past a control",
	}
	return Report{
		Format: ReportFormat, Engine: Name, Version: Version, Level: "L4",
		GeneratedAt: now.UTC().Format(time.RFC3339), Target: target, Scheme: scheme, Host: host,
		Method: "one TCP connection per address, port and declared path (TLS handshake first for \"https\"); " +
			"one minimal GET request; status line, headers and up to 8 KiB of the body read to match declared markers, then the connection closed",
		Ports: ports, RateLimit: rate, SignaturesDeclared: labels, Complete: true, Stats: st, Addresses: addrs, Limits: limits,
	}
}
