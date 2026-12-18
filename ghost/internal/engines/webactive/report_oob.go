// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package webactive

import (
	"encoding/json"
	"time"
)

// OOBReportFormat identifies the out-of-band interaction-probe evidence.
const OOBReportFormat = "ghost.webactive.oob.v1"

// OOBResult is what one witness-carrying GET produced on one address and port.
// It records only that the request was made and the target's status line; the
// body is never read, and the engine makes no claim about an interaction.
type OOBResult struct {
	Address   string `json:"address"`
	Port      int    `json:"port"`
	Status    int    `json:"status,omitempty"`
	Reachable bool   `json:"reachable,omitempty"`
	Error     string `json:"error,omitempty"`
}

// OOBReport is the evidence of one interaction-check execution. The witness
// host carries the correlation token; confirmation lives in the collector
// (internal/oob), correlated to this request out-of-band.
type OOBReport struct {
	Format      string      `json:"format"`
	Engine      string      `json:"engine"`
	Version     string      `json:"version"`
	Level       string      `json:"level"`
	GeneratedAt string      `json:"generated_at"`
	Target      string      `json:"target"`
	Scheme      string      `json:"scheme"`
	Host        string      `json:"host"`
	Path        string      `json:"path"`
	Param       string      `json:"param"`
	Witness     string      `json:"witness"` // witness host (carries the token)
	Ports       []int       `json:"ports"`
	RateLimit   int         `json:"rate_limit_per_second"`
	Complete    bool        `json:"complete"`
	Stats       Stats       `json:"stats"`
	Results     []OOBResult `json:"results"`
	Limits      []string    `json:"limits"`
}

// Marshal encodes the report deterministically.
func (r OOBReport) Marshal() ([]byte, error) { return json.MarshalIndent(r, "", "  ") }

func buildOOBReport(now time.Time, target, scheme, host, path, param, witness string, ports []int, rate int, results []OOBResult, st Stats) OOBReport {
	if results == nil {
		results = []OOBResult{}
	}
	limits := []string{
		"the engine only places a unique witness URL in the declared parameter and records that it did; it never confirms an interaction — that is the collector's out-of-band evidence (internal/oob), correlated to this request",
		"the witness URL is percent-encoded into the request line; no credential is sent, no body is read, nothing is written, no redirect is followed",
		"the witness host is minted for this request under the instance collector domain; no third-party host is contacted (D57)",
	}
	return OOBReport{
		Format: OOBReportFormat, Engine: Name, Version: Version, Level: "L3",
		GeneratedAt: now.UTC().Format(time.RFC3339), Target: target, Scheme: scheme, Host: host,
		Path: path, Param: param, Witness: witness,
		Ports: ports, RateLimit: rate, Complete: true, Stats: st, Results: results, Limits: limits,
	}
}
