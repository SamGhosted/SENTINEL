// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package sshaudit

import "encoding/json"

// ReportFormat identifies the evidence document.
const ReportFormat = "ghost.sshaudit.v1"

// Service is what one SSH key-exchange negotiation on one port found.
type Service struct {
	Port     int    `json:"port"`
	Protocol string `json:"protocol"` // always "tcp"

	// Identified is true once a valid SSH identification line was read.
	Identified      bool   `json:"identified"`
	VersionBanner   string `json:"version_banner,omitempty"`
	ProtocolVersion string `json:"protocol_version,omitempty"` // "2.0", "1.99", "1.5"
	SoftwareVersion string `json:"software_version,omitempty"`

	// KexInitRead is true once the service's own SSH_MSG_KEXINIT was read:
	// the algorithm lists below are then populated.
	KexInitRead                         bool     `json:"kex_init_read"`
	KexAlgorithms                       []string `json:"kex_algorithms,omitempty"`
	ServerHostKeyAlgorithms             []string `json:"server_host_key_algorithms,omitempty"`
	EncryptionAlgorithmsClientToServer  []string `json:"encryption_algorithms_client_to_server,omitempty"`
	EncryptionAlgorithmsServerToClient  []string `json:"encryption_algorithms_server_to_client,omitempty"`
	MacAlgorithmsClientToServer         []string `json:"mac_algorithms_client_to_server,omitempty"`
	MacAlgorithmsServerToClient         []string `json:"mac_algorithms_server_to_client,omitempty"`
	CompressionAlgorithmsClientToServer []string `json:"compression_algorithms_client_to_server,omitempty"`
	CompressionAlgorithmsServerToClient []string `json:"compression_algorithms_server_to_client,omitempty"`

	// Note explains why Identified or KexInitRead is false, or any other
	// honest observation (never a claim beyond what was read).
	Note string `json:"note,omitempty"`
}

// Host is one address with the SSH services found on it.
type Host struct {
	Address  string    `json:"address"`
	Services []Service `json:"services,omitempty"`
}

// Stats summarizes one sweep.
type Stats struct {
	Addresses       int `json:"addresses"`
	PortsPerAddress int `json:"ports_per_address"`
	Attempts        int `json:"attempts"`
	Identified      int `json:"identified"` // a valid SSH identification line was read
	KexRead         int `json:"kex_read"`   // the service's KEXINIT was read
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
