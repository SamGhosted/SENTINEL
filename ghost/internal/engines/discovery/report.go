// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package discovery

import (
	"encoding/json"
	"net/netip"
	"sort"
	"strconv"
	"time"
)

// ReportFormat identifies the evidence format.
const ReportFormat = "ghost.discovery.v1"

// Confidence levels (architecture §13).
const (
	ConfConfirmed   = "confirmed"   // the service said so itself
	ConfProbable    = "probable"    // deduced from the port convention
	ConfTheoretical = "theoretical" // open port, nothing known
)

const maxCandidateNames = 50

// Service is one open port and what it exposes by itself.
type Service struct {
	Port         int      `json:"port"`
	Protocol     string   `json:"protocol"`
	Service      string   `json:"service"`
	Confidence   string   `json:"confidence"`
	Banner       string   `json:"banner,omitempty"`
	BannerSHA256 string   `json:"banner_sha256,omitempty"`
	TLS          *TLSInfo `json:"tls,omitempty"`
	Notes        string   `json:"notes,omitempty"`
}

// TLSInfo is what a TLS service shows in its handshake (public material).
type TLSInfo struct {
	Version     string   `json:"version"`
	CipherSuite string   `json:"cipher_suite"`
	LeafSHA256  string   `json:"leaf_sha256,omitempty"`
	Subject     string   `json:"subject,omitempty"`
	Issuer      string   `json:"issuer,omitempty"`
	NotAfter    string   `json:"not_after,omitempty"`
	Names       []string `json:"names,omitempty"`
	// NamesOmitted counts the certificate names left out: beyond the
	// first maxTLSNames, duplicates, or not valid DNS names.
	NamesOmitted int `json:"names_omitted,omitempty"`
}

// Host is an address that answered (an open port or a refusal).
type Host struct {
	Address     string    `json:"address"`
	State       string    `json:"state"`
	ClosedPorts int       `json:"closed_ports"`
	Services    []Service `json:"services"`
}

// Relation links endpoints ("ip:port") that share something observable.
type Relation struct {
	Kind    string   `json:"kind"` // shares-certificate, same-banner
	Key     string   `json:"key"`  // SHA-256 of the shared item
	Members []string `json:"members"`
}

// Stats are the counts of the run.
type Stats struct {
	Addresses       int `json:"addresses"`
	PortsPerAddress int `json:"ports_per_address"`
	Attempts        int `json:"attempts"`
	HostsUp         int `json:"hosts_up"`
	Open            int `json:"open"`
	Closed          int `json:"closed"`
	NoResponse      int `json:"no_response"`
	SkippedSilent   int `json:"skipped_silent_host"`
	// NotProbed counts connections not attempted because the token's
	// lifetime would have ended during them (the report is then incomplete).
	NotProbed int `json:"not_probed"`
}

// add sums the per-address counts.
func (s *Stats) add(o Stats) {
	s.Attempts += o.Attempts
	s.Open += o.Open
	s.Closed += o.Closed
	s.NoResponse += o.NoResponse
	s.SkippedSilent += o.SkippedSilent
	s.NotProbed += o.NotProbed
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
	// Complete is false when part of the map was not attempted (see
	// Stats.NotProbed and Limits).
	Complete  bool       `json:"complete"`
	Stats     Stats      `json:"stats"`
	Hosts     []Host     `json:"hosts"`
	Relations []Relation `json:"relations"`
	// CandidateNames are names seen in certificates. They are candidates
	// (§4.4): nothing is done on them unless a mandate covers them.
	CandidateNames []string `json:"candidate_names"`
	Limits         []string `json:"limits"`
}

// Marshal encodes the report deterministically.
func (r Report) Marshal() ([]byte, error) { return json.MarshalIndent(r, "", "  ") }

func buildReport(now time.Time, target string, hosts []Host, st Stats, rate, parallel int, ports []int) Report {
	sort.Slice(hosts, func(i, j int) bool { return addrLess(hosts[i].Address, hosts[j].Address) })
	names := map[string]bool{}
	byCert := map[string][]string{}
	byBanner := map[string][]string{}
	for i := range hosts {
		sort.Slice(hosts[i].Services, func(a, b int) bool { return hosts[i].Services[a].Port < hosts[i].Services[b].Port })
		for _, s := range hosts[i].Services {
			ep := hosts[i].Address + ":" + strconv.Itoa(s.Port)
			if s.TLS != nil {
				if s.TLS.LeafSHA256 != "" {
					byCert[s.TLS.LeafSHA256] = append(byCert[s.TLS.LeafSHA256], ep)
				}
				for _, n := range s.TLS.Names {
					names[n] = true
				}
			}
			if s.BannerSHA256 != "" {
				byBanner[s.BannerSHA256] = append(byBanner[s.BannerSHA256], ep)
			}
		}
	}
	if hosts == nil {
		hosts = []Host{}
	}
	rels := []Relation{}
	collect := func(kind string, m map[string][]string) {
		for k, members := range m {
			if len(members) >= 2 {
				rels = append(rels, Relation{Kind: kind, Key: k, Members: members})
			}
		}
	}
	collect("shares-certificate", byCert)
	collect("same-banner", byBanner)
	sort.Slice(rels, func(i, j int) bool {
		if rels[i].Kind != rels[j].Kind {
			return rels[i].Kind < rels[j].Kind
		}
		return rels[i].Key < rels[j].Key
	})
	cands := make([]string, 0, len(names))
	for n := range names {
		cands = append(cands, n)
	}
	sort.Strings(cands)
	if len(cands) > maxCandidateNames {
		cands = cands[:maxCandidateNames]
	}
	limits := []string{
		"a closed or filtered port is not proof that no service exists: only what answers is mapped",
		"services that stay silent are identified by port convention only (probable)",
		"no server name is presented: virtual hosts are not enumerated",
	}
	if st.NotProbed > 0 {
		limits = append(limits, "incomplete: "+strconv.Itoa(st.NotProbed)+
			" connection(s) not attempted, the execution token would have expired; narrow the request or raise rate_rps within the mandate")
	}
	return Report{
		Format: ReportFormat, Engine: Name, Version: Version, Level: "L2",
		GeneratedAt: now.UTC().Format(time.RFC3339), Target: target,
		Method: "one TCP connection per address and port, at most " + strconv.Itoa(parallel) +
			" address(es) at a time and one connection at a time per address; banner read without sending, or TLS handshake on TLS ports; no request, no credentials",
		Ports: ports, RateLimit: rate, Complete: st.NotProbed == 0, Stats: st, Hosts: hosts, Relations: rels,
		CandidateNames: cands, Limits: limits,
	}
}

// addrLess orders addresses numerically (textual order would put 10 before 2).
func addrLess(a, b string) bool {
	pa, pb := parseAddr(a), parseAddr(b)
	if pa.IsValid() && pb.IsValid() {
		return pa.Less(pb)
	}
	return a < b
}

func parseAddr(s string) netip.Addr { a, _ := netip.ParseAddr(s); return a }
