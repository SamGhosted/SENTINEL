// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package active

import (
	"encoding/json"
	"time"
)

// ReportFormat identifies the evidence format.
const ReportFormat = "ghost.active.v1"

// PathResult is what one GET request to one path confirmed, or the
// connection-level reason it could not be confirmed. Only facts needed to
// reproduce the observation are kept: no response body, ever (see probe.go).
type PathResult struct {
	Path string `json:"path"`
	// Reachable is true once an HTTP response was parsed, whatever its
	// status: the service answered as HTTP, over this scheme, on this path.
	Reachable bool `json:"reachable"`
	// Status is the HTTP status code; zero when no response was read.
	Status int `json:"status,omitempty"`
	// ContentType and ContentLength are the response's own header values,
	// copied verbatim (bounded, sanitized): they are not re-derived or
	// trusted beyond being shown as what the service claimed.
	ContentType   string `json:"content_type,omitempty"`
	ContentLength string `json:"content_length,omitempty"`
	ETag          string `json:"etag,omitempty"`
	// SameAsWitness is true when the answer has the same headers as the
	// answer to a path that cannot exist: an application that answers every
	// path with the same page (lab correction C35), so the 2xx proves nothing.
	SameAsWitness bool `json:"same_as_witness,omitempty"`
	// Error is the connection-level reason no response was read (refused,
	// timed out, not HTTP); empty when Reachable.
	Error string `json:"error,omitempty"`
}

// AddressResult is every path checked on one address and port.
type AddressResult struct {
	Address string       `json:"address"`
	Port    int          `json:"port"`
	Paths   []PathResult `json:"paths"`
	// Witness is the answer to a random path that cannot exist, asked first.
	Witness *PathResult `json:"witness,omitempty"`
}

// Stats are the counts of the run.
type Stats struct {
	Addresses int `json:"addresses"`
	Attempts  int `json:"attempts"`
	Responded int `json:"responded"`
	// Exposed counts the paths that answered with a 2xx status: the
	// confirmed observations this execution's findings are built from.
	Exposed int `json:"exposed"`
}

// Report is the evidence of one execution. The same network and the same
// request give the same bytes (§13): lists are produced in a fixed order
// (addresses, then ports, then paths, all already sorted before the sweep)
// and the clock is injected.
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
	// Complete is always true: a run that could not finish (egress refusal,
	// kill switch, budget or deadline exceeded) produces no report at all
	// (fail closed, Engine.Execute returns an error instead) rather than a
	// partial one.
	Complete  bool            `json:"complete"`
	Stats     Stats           `json:"stats"`
	Addresses []AddressResult `json:"addresses"`
	Limits    []string        `json:"limits"`
}

// Marshal encodes the report deterministically.
func (r Report) Marshal() ([]byte, error) { return json.MarshalIndent(r, "", "  ") }

func buildReport(now time.Time, target, scheme, host string, ports []int, rate int, addrs []AddressResult, st Stats) Report {
	if addrs == nil {
		addrs = []AddressResult{}
	}
	limits := []string{
		"a 2xx status is the only confirmed observation (the path answers publicly); anything else is recorded but is not a finding",
		"the response body is never read: a finding reports that a path answers, not what it contains",
		"a redirect or an authentication challenge is not followed or attempted: this engine confirms reachability, it does not try to get past a control",
	}
	return Report{
		Format: ReportFormat, Engine: Name, Version: Version, Level: "L3",
		GeneratedAt: now.UTC().Format(time.RFC3339), Target: target, Scheme: scheme, Host: host,
		Method: "one TCP connection per address, port and declared path (TLS handshake first for \"https\"); " +
			"one minimal GET request, status line and headers read, body never read, connection then closed",
		Ports: ports, RateLimit: rate, Complete: true, Stats: st, Addresses: addrs, Limits: limits,
	}
}
