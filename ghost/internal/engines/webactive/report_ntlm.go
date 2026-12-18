// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package webactive

import (
	"encoding/json"
	"time"
)

// NTLMReportFormat identifies the NTLM information-disclosure evidence format.
const NTLMReportFormat = "ghost.webactive.ntlm.v1"

// NTLMResult is what one GET carrying a credential-less Type-1 negotiate token
// confirmed on one address and port. No response body, ever; no Type-3 is ever
// sent, so nothing is authenticated.
type NTLMResult struct {
	Address string `json:"address"`
	Port    int    `json:"port"`
	Status  int    `json:"status,omitempty"`
	// NTLMOffered is true when the endpoint answered the negotiate token with
	// an NTLM Type-2 challenge.
	NTLMOffered bool `json:"ntlm_offered,omitempty"`
	// The internal names the Type-2 challenge volunteered, when any.
	TargetName      string `json:"target_name,omitempty"`
	NetBIOSDomain   string `json:"netbios_domain,omitempty"`
	NetBIOSComputer string `json:"netbios_computer,omitempty"`
	DNSDomain       string `json:"dns_domain,omitempty"`
	DNSComputer     string `json:"dns_computer,omitempty"`
	DNSForest       string `json:"dns_forest,omitempty"`
	// Disclosed is true when the Type-2 leaked at least one internal name: the
	// confirmed observation a finding is built from.
	Disclosed bool   `json:"disclosed,omitempty"`
	Error     string `json:"error,omitempty"`
}

// NTLMReport is the evidence of one ntlm-info-check execution.
type NTLMReport struct {
	Format      string       `json:"format"`
	Engine      string       `json:"engine"`
	Version     string       `json:"version"`
	Level       string       `json:"level"`
	GeneratedAt string       `json:"generated_at"`
	Target      string       `json:"target"`
	Scheme      string       `json:"scheme"`
	Host        string       `json:"host"`
	Path        string       `json:"path"`
	Ports       []int        `json:"ports"`
	RateLimit   int          `json:"rate_limit_per_second"`
	Complete    bool         `json:"complete"`
	Stats       Stats        `json:"stats"`
	Results     []NTLMResult `json:"results"`
	Limits      []string     `json:"limits"`
}

// Marshal encodes the report deterministically.
func (r NTLMReport) Marshal() ([]byte, error) { return json.MarshalIndent(r, "", "  ") }

func buildNTLMReport(now time.Time, target, scheme, host, path string, ports []int, rate int, results []NTLMResult, st Stats) NTLMReport {
	if results == nil {
		results = []NTLMResult{}
	}
	limits := []string{
		"a Type-2 challenge that leaks at least one internal name (NetBIOS or DNS domain, computer or forest) is the only confirmed observation; an endpoint that merely offers NTLM is recorded but is not a finding",
		"a Type-1 negotiate token carries no credential and no Type-3 is ever sent: nothing is authenticated, this engine reads the names the server volunteers unprompted",
		"the response body is never read: a finding reports the disclosed names from the WWW-Authenticate challenge, not the response content",
		"the token and challenge are decoded with every offset and length checked against the message bounds; the challenge comes from the target and is never trusted",
	}
	return NTLMReport{
		Format: NTLMReportFormat, Engine: Name, Version: Version, Level: "L3",
		GeneratedAt: now.UTC().Format(time.RFC3339), Target: target, Scheme: scheme, Host: host,
		Path:  path,
		Ports: ports, RateLimit: rate, Complete: true, Stats: st, Results: results, Limits: limits,
	}
}
