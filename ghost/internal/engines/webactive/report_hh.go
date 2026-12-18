// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package webactive

import (
	"encoding/json"
	"time"
)

// HHReportFormat identifies the host-header evidence format.
const HHReportFormat = "ghost.webactive.hostheader.v1"

// HHResult is what one GET carrying the witness X-Forwarded-Host confirmed on
// one address and port. No response body, ever.
type HHResult struct {
	Address string `json:"address"`
	Port    int    `json:"port"`
	Status  int    `json:"status,omitempty"`
	// Location is the redirect Location header value (sanitized).
	Location string `json:"location,omitempty"`
	// Reflected is true when the witness host appears in Location: the
	// X-Forwarded-Host is reflected into the redirect.
	Reflected bool   `json:"reflected,omitempty"`
	Error     string `json:"error,omitempty"`
}

// HHReport is the evidence of one host-header-check execution.
type HHReport struct {
	Format      string     `json:"format"`
	Engine      string     `json:"engine"`
	Version     string     `json:"version"`
	Level       string     `json:"level"`
	GeneratedAt string     `json:"generated_at"`
	Target      string     `json:"target"`
	Scheme      string     `json:"scheme"`
	Host        string     `json:"host"`
	Path        string     `json:"path"`
	WitnessHost string     `json:"witness_host"`
	Ports       []int      `json:"ports"`
	RateLimit   int        `json:"rate_limit_per_second"`
	Complete    bool       `json:"complete"`
	Stats       Stats      `json:"stats"`
	Results     []HHResult `json:"results"`
	Limits      []string   `json:"limits"`
}

// Marshal encodes the report deterministically.
func (r HHReport) Marshal() ([]byte, error) { return json.MarshalIndent(r, "", "  ") }

func buildHHReport(now time.Time, target, scheme, host, path string, ports []int, rate int, results []HHResult, st Stats) HHReport {
	if results == nil {
		results = []HHResult{}
	}
	limits := []string{
		"a witness host reflected into the redirect Location is the only confirmed observation; every other outcome is recorded but is not a finding",
		"the witness X-Forwarded-Host is a fixed value the instance does not own; nothing is sent beyond one GET with that header, no credential, no body read, nothing written, and the redirect is never followed",
		"the response body is never read: a finding reports the reflected Location header, not the response content",
	}
	return HHReport{
		Format: HHReportFormat, Engine: Name, Version: Version, Level: "L3",
		GeneratedAt: now.UTC().Format(time.RFC3339), Target: target, Scheme: scheme, Host: host,
		Path: path, WitnessHost: witnessHost,
		Ports: ports, RateLimit: rate, Complete: true, Stats: st, Results: results, Limits: limits,
	}
}
