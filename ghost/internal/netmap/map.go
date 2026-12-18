// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package netmap

import (
	"encoding/json"
	"net/netip"
	"sort"
	"strings"
	"unicode/utf8"
)

// ReportFormat identifies the evidence format.
const ReportFormat = "ghost.netmap.v1"

// Confidence levels (architecture §13). A device type is at most probable.
const (
	ConfConfirmed   = "confirmed"
	ConfProbable    = "probable"
	ConfTheoretical = "theoretical"
)

// Device types (inferences, see Infer).
const (
	TypeWebServer        = "web-server"
	TypeMailServer       = "mail-server"
	TypeFileTransfer     = "file-transfer-server"
	TypeDatabase         = "database-server"
	TypePrinter          = "printer"
	TypeNetworkEquipment = "network-equipment"
	TypeWindowsHost      = "windows-host"
	TypeRemoteAccess     = "remote-access-host"
	TypeGeneralServer    = "general-server"
	TypeUnknown          = "unknown"
	maxField             = 120
	maxNames             = 20
	maxServicesPerDevice = 64
	maxHintsPerDevice    = 8
	maxRelationMembers   = 32
	maxRelations         = 256
	maxEvidenceBytes     = 64 << 20
)

// TLS is what a TLS service shows in its handshake (public material).
type TLS struct {
	Version     string   `json:"version,omitempty"`
	CipherSuite string   `json:"cipher_suite,omitempty"`
	Subject     string   `json:"subject,omitempty"`
	Issuer      string   `json:"issuer,omitempty"`
	NotAfter    string   `json:"not_after,omitempty"`
	LeafSHA256  string   `json:"leaf_sha256,omitempty"`
	Names       []string `json:"names,omitempty"`
}

// Service is an open port identified on a device.
type Service struct {
	Port       int    `json:"port"`
	Protocol   string `json:"protocol"`
	Service    string `json:"service"`
	Confidence string `json:"confidence"`
	// Basis tells how the service was named: "banner" (it said so),
	// "http-head" (answered a HEAD request), "tls-handshake", or
	// "port-convention" (a hypothesis).
	Basis   string `json:"basis"`
	Version string `json:"version,omitempty"`
	// Banner is the bounded, sanitized greeting or Server header.
	Banner string `json:"banner,omitempty"`
	TLS    *TLS   `json:"tls,omitempty"`
}

// OSHint is a clue about the operating system, with where it comes from.
type OSHint struct {
	OS         string `json:"os"`
	Source     string `json:"source"`
	Confidence string `json:"confidence"`
}

// Device is one address that answered.
type Device struct {
	Address string `json:"address"`
	State   string `json:"state"`
	// ClosedPorts counts ports that refused the connection.
	ClosedPorts int       `json:"closed_ports"`
	Services    []Service `json:"services"`
	// Type is the probable kind of equipment, TypeBasis the clues behind it.
	Type           string   `json:"type"`
	TypeConfidence string   `json:"type_confidence"`
	TypeBasis      []string `json:"type_basis"`
	OSHints        []OSHint `json:"os_hints"`
}

// Relation links endpoints ("ip:port") that share something observable.
type Relation struct {
	Kind    string   `json:"kind"` // shares-certificate, same-banner, same-software
	Key     string   `json:"key"`  // SHA-256 of the shared item
	Members []string `json:"members"`
}

// Source is an engine evidence the map was built from, for traceability.
type Source struct {
	Engine         string `json:"engine"`
	Target         string `json:"target"`
	EvidenceSHA256 string `json:"evidence_sha256"`
}

// Stats are the counts of the run.
type Stats struct {
	Addresses       int `json:"addresses"`
	PortsPerAddress int `json:"ports_per_address"`
	DiscoveryChunks int `json:"discovery_requests"`
	Fingerprinted   int `json:"fingerprint_requests"`
	Devices         int `json:"devices"`
	Services        int `json:"services"`
}

// Map is the evidence of one mapping run. Lists are sorted and the clock is
// injected: the same network gives the same bytes (§13).
type Map struct {
	Format      string `json:"format"`
	Engine      string `json:"engine"`
	Version     string `json:"version"`
	Level       string `json:"level"`
	GeneratedAt string `json:"generated_at"`
	Range       string `json:"range"`
	Method      string `json:"method"`
	Ports       []int  `json:"ports"`
	RateLimit   int    `json:"rate_limit_per_second"`
	// Complete is true when every planned request was executed.
	Complete  bool       `json:"complete"`
	Stats     Stats      `json:"stats"`
	Devices   []Device   `json:"devices"`
	Relations []Relation `json:"relations"`
	Sources   []Source   `json:"sources"`
	Limits    []string   `json:"limits"`
}

// Marshal encodes the map deterministically.
func (m Map) Marshal() ([]byte, error) { return json.MarshalIndent(m, "", "  ") }

func addrLess(a, b string) bool {
	pa, errA := netip.ParseAddr(a)
	pb, errB := netip.ParseAddr(b)
	if errA == nil && errB == nil {
		return pa.Less(pb)
	}
	return a < b
}

func sortMap(m *Map) {
	sort.Slice(m.Devices, func(i, j int) bool { return addrLess(m.Devices[i].Address, m.Devices[j].Address) })
	for i := range m.Devices {
		d := &m.Devices[i]
		sort.Slice(d.Services, func(a, b int) bool { return d.Services[a].Port < d.Services[b].Port })
		sort.Strings(d.TypeBasis)
		sort.Slice(d.OSHints, func(a, b int) bool {
			if d.OSHints[a].OS != d.OSHints[b].OS {
				return d.OSHints[a].OS < d.OSHints[b].OS
			}
			return d.OSHints[a].Source < d.OSHints[b].Source
		})
	}
	sort.Slice(m.Relations, func(i, j int) bool {
		if m.Relations[i].Kind != m.Relations[j].Kind {
			return m.Relations[i].Kind < m.Relations[j].Kind
		}
		return m.Relations[i].Key < m.Relations[j].Key
	})
	sort.Slice(m.Sources, func(i, j int) bool {
		a, b := m.Sources[i], m.Sources[j]
		if a.Engine != b.Engine {
			return a.Engine < b.Engine
		}
		return addrLess(strings.SplitN(a.Target, "/", 2)[0], strings.SplitN(b.Target, "/", 2)[0])
	})
}

// oneLine bounds and sanitizes a value that came from the network: control
// characters (including "\r" and "\n", which would let a hostile value
// smuggle a second line into the evidence) are removed or become a space, the
// result is valid UTF-8 and is cut to maxField bytes on a rune boundary.
func oneLine(s string) string {
	s = strings.Map(func(r rune) rune {
		switch {
		case r == '\r' || r == '\n' || r == '\t':
			return ' '
		case r < 0x20 || r == 0x7f:
			return -1
		default:
			return r
		}
	}, s)
	s = strings.ToValidUTF8(s, "")
	s = strings.TrimSpace(s)
	if len(s) <= maxField {
		return s
	}
	cut := maxField
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + "…"
}
