// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package smbaudit

import "encoding/json"

// ReportFormat identifies the evidence document.
const ReportFormat = "ghost.smbaudit.v1"

// Service is what the SMB negotiation on one port revealed.
type Service struct {
	Port     int    `json:"port"`
	Protocol string `json:"protocol"` // always "tcp"

	// SMB2Negotiated is true once an SMB2 NEGOTIATE response was read; the
	// signing and dialect fields below are then meaningful.
	SMB2Negotiated bool `json:"smb2_negotiated"`
	// Dialect is the SMB2 dialect the server selected among those the engine
	// offered (for example "3.0.2"). It is a floor, not the server's maximum
	// (the engine does not offer SMB 3.1.1), so it is recorded, not judged.
	Dialect string `json:"dialect,omitempty"`
	// SigningRequired / SigningEnabled are the server's advertised signing
	// policy (SMB2 NEGOTIATE response SecurityMode).
	SigningEnabled  bool `json:"signing_enabled"`
	SigningRequired bool `json:"signing_required"`

	// SMB1Responded is true when the service answered the legacy SMBv1
	// SMB_COM_NEGOTIATE: SMBv1 is reachable.
	SMB1Responded bool `json:"smb1_responded"`

	// Note is an honest observation about why a field is unset (never a claim
	// beyond what was read).
	Note string `json:"note,omitempty"`
}

// Host is one address with the SMB services found on it.
type Host struct {
	Address  string    `json:"address"`
	Services []Service `json:"services,omitempty"`
}

// Stats summarizes one sweep.
type Stats struct {
	Addresses       int `json:"addresses"`
	PortsPerAddress int `json:"ports_per_address"`
	Connections     int `json:"connections"` // connections actually opened
	SMB2Negotiated  int `json:"smb2_negotiated"`
	SMB1Responded   int `json:"smb1_responded"`
	Closed          int `json:"closed"`
	NoResponse      int `json:"no_response"`
}

// Report is the engine's evidence (Execute's Result.Evidence).
type Report struct {
	Format      string `json:"format"`
	Version     string `json:"version"`
	GeneratedAt string `json:"generated_at"`
	Target      string `json:"target"`
	Rate        int    `json:"rate_rps"`
	Hosts       []Host `json:"hosts,omitempty"`
	Stats       Stats  `json:"stats"`
}

// Marshal encodes the report deterministically.
func (r Report) Marshal() ([]byte, error) { return json.MarshalIndent(r, "", "  ") }

func buildReport(generatedAt, target string, hosts []Host, stats Stats, rate int) Report {
	return Report{
		Format: ReportFormat, Version: Version, GeneratedAt: generatedAt, Target: target,
		Rate: rate, Hosts: hosts, Stats: stats,
	}
}
