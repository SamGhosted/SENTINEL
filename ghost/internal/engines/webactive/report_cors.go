// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package webactive

import (
	"encoding/json"
	"time"
)

// CORSReportFormat identifies the CORS evidence format.
const CORSReportFormat = "ghost.webactive.cors.v1"

// CORSResult is what one GET carrying the witness Origin confirmed on one
// address and port. No response body, ever.
type CORSResult struct {
	Address string `json:"address"`
	Port    int    `json:"port"`
	Status  int    `json:"status,omitempty"`
	ACAO    string `json:"acao,omitempty"`
	ACAC    string `json:"acac,omitempty"`
	// Reflected is true when Access-Control-Allow-Origin echoed the witness
	// Origin the instance does not own: any site would be trusted.
	Reflected bool `json:"reflected,omitempty"`
	// Wildcard is true when Access-Control-Allow-Origin was "*".
	Wildcard bool `json:"wildcard,omitempty"`
	// Credentials is true when Access-Control-Allow-Credentials was "true".
	Credentials bool   `json:"credentials,omitempty"`
	Error       string `json:"error,omitempty"`
}

// CORSReport is the evidence of one cors-witness-check execution.
type CORSReport struct {
	Format      string       `json:"format"`
	Engine      string       `json:"engine"`
	Version     string       `json:"version"`
	Level       string       `json:"level"`
	GeneratedAt string       `json:"generated_at"`
	Target      string       `json:"target"`
	Scheme      string       `json:"scheme"`
	Host        string       `json:"host"`
	Path        string       `json:"path"`
	Origin      string       `json:"origin"`
	Ports       []int        `json:"ports"`
	RateLimit   int          `json:"rate_limit_per_second"`
	Complete    bool         `json:"complete"`
	Stats       Stats        `json:"stats"`
	Results     []CORSResult `json:"results"`
	Limits      []string     `json:"limits"`
}

// Marshal encodes the report deterministically.
func (r CORSReport) Marshal() ([]byte, error) { return json.MarshalIndent(r, "", "  ") }

func buildCORSReport(now time.Time, target, scheme, host, path string, ports []int, rate int, results []CORSResult, st Stats) CORSReport {
	if results == nil {
		results = []CORSResult{}
	}
	limits := []string{
		"a reflected or wildcard Access-Control-Allow-Origin is the only confirmed observation; every other outcome is recorded but is not a finding",
		"the witness Origin is a fixed value the instance does not own; nothing is sent beyond one GET with that header, no credential, no body read, nothing written",
		"the response body is never read: a finding reports the CORS headers, not the response content",
	}
	return CORSReport{
		Format: CORSReportFormat, Engine: Name, Version: Version, Level: "L3",
		GeneratedAt: now.UTC().Format(time.RFC3339), Target: target, Scheme: scheme, Host: host,
		Path: path, Origin: witnessOrigin,
		Ports: ports, RateLimit: rate, Complete: true, Stats: st, Results: results, Limits: limits,
	}
}
