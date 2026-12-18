// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package fingerprint

import (
	"encoding/json"
	"net/netip"
	"sort"
	"time"
)

// ReportFormat identifies the evidence format.
const ReportFormat = "ghost.fingerprint.v1"

// Confidence levels (architecture §13).
const (
	ConfConfirmed = "confirmed" // the service said so itself
	ConfProbable  = "probable"  // deduced from the port convention
)

// Service is one open port and what it says about itself.
type Service struct {
	Port     int    `json:"port"`
	Protocol string `json:"protocol"`
	// Kind is how the port was read: banner, http or tls.
	Kind       string `json:"kind"`
	Service    string `json:"service"`
	Confidence string `json:"confidence"`
	// Version is the product/version token the service announced, when it
	// has one (bounded, sanitized).
	Version string `json:"version,omitempty"`
	// Banner is the greeting line or the HTTP Server header (bounded,
	// sanitized).
	Banner string   `json:"banner,omitempty"`
	TLS    *TLSInfo `json:"tls,omitempty"`
}

// TLSInfo is what a TLS service shows in its handshake (public material).
// No judgement is made on the certificate.
type TLSInfo struct {
	Version string `json:"version"`
	Subject string `json:"subject,omitempty"`
	Issuer  string `json:"issuer,omitempty"`
}

// Host is an address on which at least one service was fingerprinted.
type Host struct {
	Address  string    `json:"address"`
	Services []Service `json:"services"`
}

// Stats are the counts of the run.
type Stats struct {
	Addresses       int `json:"addresses"`
	PortsPerAddress int `json:"ports_per_address"`
	Attempts        int `json:"attempts"`
	Identified      int `json:"identified"`
	Unidentified    int `json:"unidentified"`
	Closed          int `json:"closed"`
	NoResponse      int `json:"no_response"`
}

// Report is the evidence of one execution. Lists are sorted and the clock is
// injected: the same network gives the same bytes (§13).
type Report struct {
	Format      string `json:"format"`
	Engine      string `json:"engine"`
	Version     string `json:"version"`
	Level       string `json:"level"`
	GeneratedAt string `json:"generated_at"`
	Target      string `json:"target"`
	Method      string `json:"method"`
	Ports       []int  `json:"ports"`
	RateLimit   int    `json:"rate_limit_per_second"`
	// Complete is true when every planned connection was attempted.
	Complete bool     `json:"complete"`
	Stats    Stats    `json:"stats"`
	Hosts    []Host   `json:"hosts"`
	Limits   []string `json:"limits"`
}

// Marshal encodes the report deterministically.
func (r Report) Marshal() ([]byte, error) { return json.MarshalIndent(r, "", "  ") }

func buildReport(now time.Time, target string, hosts []Host, st Stats, rate int, ports []int) Report {
	sort.Slice(hosts, func(i, j int) bool { return addrLess(hosts[i].Address, hosts[j].Address) })
	for i := range hosts {
		sort.Slice(hosts[i].Services, func(a, b int) bool { return hosts[i].Services[a].Port < hosts[i].Services[b].Port })
	}
	if hosts == nil {
		hosts = []Host{}
	}
	return Report{
		Format: ReportFormat, Engine: Name, Version: Version, Level: "L2",
		GeneratedAt: now.UTC().Format(time.RFC3339), Target: target,
		Method: "one TCP connection per address and port, one at a time; banner read without sending, one minimal HEAD request " +
			"(Server header only, no body), or TLS handshake; no credentials, no authentication attempt",
		Ports: ports, RateLimit: rate, Complete: true, Stats: st, Hosts: hosts,
		Limits: []string{
			"a service that sends no banner and was not asked is named by port convention only (not reported as identified by itself)",
			"a banner or Server header is what the service claims, not proof of the real software or patch level",
			"the certificate is described, never judged: trust, expiry and chain are out of scope here",
			"no server name is presented: virtual hosts are not enumerated",
			"closed or filtered ports are not proof that no service exists",
		},
	}
}

func addrLess(a, b string) bool {
	pa, errA := netip.ParseAddr(a)
	pb, errB := netip.ParseAddr(b)
	if errA == nil && errB == nil {
		return pa.Less(pb)
	}
	return a < b
}
