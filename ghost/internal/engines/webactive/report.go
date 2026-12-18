// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package webactive

import (
	"encoding/json"
	"time"
)

// ReportFormat identifies the evidence format.
const ReportFormat = "ghost.webactive.v1"

// ObjectResult is what one GET request to one path confirmed, or the
// connection-level reason it could not be confirmed. No response body, ever.
type ObjectResult struct {
	Reachable     bool   `json:"reachable"`
	Status        int    `json:"status,omitempty"`
	ContentType   string `json:"content_type,omitempty"`
	ContentLength string `json:"content_length,omitempty"`
	ETag          string `json:"etag,omitempty"`
	// ACAO and ACAC are the Access-Control-Allow-Origin and
	// Access-Control-Allow-Credentials response headers, captured only when
	// the probe sent an Origin (the cors-witness-check technique).
	ACAO string `json:"acao,omitempty"`
	ACAC string `json:"acac,omitempty"`
	// Location is the redirect Location header, captured only when the probe
	// sent an X-Forwarded-Host (the host-header-check technique).
	Location string `json:"location,omitempty"`
	// WWWAuthenticate is the WWW-Authenticate response header, captured only
	// when the probe sent a Type-1 negotiate token (the ntlm-info-check
	// technique). It holds the base64 Type-2 challenge to decode.
	WWWAuthenticate string `json:"www_authenticate,omitempty"`
	Error           string `json:"error,omitempty"`
}

// AddressObject is the witness object and the baseline on one address and
// port, with the verdict.
type AddressObject struct {
	Address  string       `json:"address"`
	Port     int          `json:"port"`
	Object   ObjectResult `json:"object"`
	Baseline ObjectResult `json:"baseline"`
	// Exposed is true when the object answered 2xx and the baseline did not
	// answer the same way: the object reference is served without
	// authentication. Confirmed observation.
	Exposed bool `json:"exposed"`
	// Inconclusive is true when the object answered 2xx but the baseline
	// answered the same way: the application answers every identifier the
	// same, so the 2xx proves nothing.
	Inconclusive bool `json:"inconclusive,omitempty"`
}

// Stats are the counts of the run.
type Stats struct {
	Addresses int `json:"addresses"`
	Attempts  int `json:"attempts"`
	Responded int `json:"responded"`
	// Exposed counts the addresses where the object answered without
	// authentication: the confirmed observations findings are built from.
	Exposed int `json:"exposed"`
}

// Report is the evidence of one execution. The same network and request give
// the same bytes (§13): lists are in a fixed order and the clock is injected.
type Report struct {
	Format       string          `json:"format"`
	Engine       string          `json:"engine"`
	Version      string          `json:"version"`
	Level        string          `json:"level"`
	GeneratedAt  string          `json:"generated_at"`
	Target       string          `json:"target"`
	Scheme       string          `json:"scheme"`
	Host         string          `json:"host"`
	ObjectPath   string          `json:"object_path"`
	BaselinePath string          `json:"baseline_path"`
	Ports        []int           `json:"ports"`
	RateLimit    int             `json:"rate_limit_per_second"`
	Complete     bool            `json:"complete"`
	Stats        Stats           `json:"stats"`
	Results      []AddressObject `json:"results"`
	Limits       []string        `json:"limits"`
}

// Marshal encodes the report deterministically.
func (r Report) Marshal() ([]byte, error) { return json.MarshalIndent(r, "", "  ") }

func buildReport(now time.Time, target, scheme, host, objectPath, baselinePath string, ports []int, rate int, results []AddressObject, st Stats) Report {
	if results == nil {
		results = []AddressObject{}
	}
	limits := []string{
		"only an object that answers 2xx while a non-existent sibling identifier does not is a confirmed observation (served without authentication); every other outcome is recorded but is not a finding",
		"the response body is never read: a finding reports that an object answers without authentication, not what it contains",
		"no credential is ever sent and no redirect is followed: this engine confirms access without authentication, it does not try to get past a control",
		"the object and the baseline are witness references the operator declared for the test; no other party's object is requested (D57)",
	}
	return Report{
		Format: ReportFormat, Engine: Name, Version: Version, Level: "L3",
		GeneratedAt: now.UTC().Format(time.RFC3339), Target: target, Scheme: scheme, Host: host,
		ObjectPath: objectPath, BaselinePath: baselinePath,
		Ports: ports, RateLimit: rate, Complete: true, Stats: st, Results: results, Limits: limits,
	}
}
