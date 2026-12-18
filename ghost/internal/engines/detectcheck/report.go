// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package detectcheck

import (
	"encoding/json"
	"time"
)

// ReportFormat identifies the replay evidence format.
const ReportFormat = "ghost.detectcheck.v1"

// TechniqueResult is what one replayed technique did: the declared ATT&CK
// identifier and path, whether the request was actually written to the
// connection (the trace was emitted), when, and the status the service
// answered with. No header, no body, nothing the target said beyond the code.
type TechniqueResult struct {
	AttckID string `json:"attck_id"`
	Path    string `json:"path"`
	// Emitted is true once the request was written: the trace exists in the
	// client's logs, whatever the service answered.
	Emitted bool `json:"emitted"`
	// ReplayedAt is the injected clock's time when the request was written
	// (RFC 3339, UTC); empty when nothing was emitted.
	ReplayedAt string `json:"replayed_at,omitempty"`
	// Status is the HTTP status code; zero when no response was read.
	Status int `json:"status,omitempty"`
	// Error is the connection-level reason there was no emission or no
	// response; empty on a clean exchange.
	Error string `json:"error,omitempty"`
}

// AddressResult is every technique replayed on one address and port.
type AddressResult struct {
	Address    string            `json:"address"`
	Port       int               `json:"port"`
	Techniques []TechniqueResult `json:"techniques"`
}

// Stats are the counts of the run.
type Stats struct {
	Addresses int `json:"addresses"`
	Attempts  int `json:"attempts"`
	// Emitted counts requests actually written: the replays the coverage map
	// can be built from.
	Emitted   int `json:"emitted"`
	Responded int `json:"responded"`
}

// Report is the evidence of one execution, and the reference list the client's
// detections are compared to. The same network and the same request give the
// same bytes (§13): lists are produced in a fixed order and the clock is
// injected.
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
	// Declared is the sorted "attckID=path" list the operator declared.
	Declared []string `json:"techniques_declared"`
	// Complete is always true: a run that could not finish produces no report
	// at all (fail closed, Engine.Execute returns an error instead).
	Complete  bool            `json:"complete"`
	Stats     Stats           `json:"stats"`
	Addresses []AddressResult `json:"addresses"`
	Limits    []string        `json:"limits"`
}

// Marshal encodes the report deterministically.
func (r Report) Marshal() ([]byte, error) { return json.MarshalIndent(r, "", "  ") }

func buildReport(now time.Time, target, scheme, host string, ports []int, rate int, techs []Technique, addrs []AddressResult, st Stats) Report {
	if addrs == nil {
		addrs = []AddressResult{}
	}
	declared := make([]string, len(techs))
	for i, t := range techs {
		declared[i] = t.AttckID + "=" + t.Path
	}
	limits := []string{
		"each replay is one benign GET to a declared path, tagged with an ATT&CK identifier in this evidence only: it stands for the trace the technique would leave, it does not perform the technique",
		"the response body is never read and no authentication or redirect is attempted: the engine produces a trace to be detected, it does not try to get access",
		"a replay shows what was emitted and when; whether the client's detection saw it is established only by comparing with the client's own detection export",
	}
	return Report{
		Format: ReportFormat, Engine: Name, Version: Version, Level: "L3",
		GeneratedAt: now.UTC().Format(time.RFC3339), Target: target, Scheme: scheme, Host: host,
		Method: "one TCP connection per address, port and declared technique (TLS handshake first for \"https\"); " +
			"one fixed-form GET request; status line read, body left unread, connection closed",
		Ports: ports, RateLimit: rate, Declared: declared, Complete: true, Stats: st, Addresses: addrs, Limits: limits,
	}
}
