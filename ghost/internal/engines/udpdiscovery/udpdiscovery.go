// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

// Package udpdiscovery is the L2 UDP service discovery (roadmap B46): for
// each address and port of the token, ONE small datagram that the protocol
// itself defines as a harmless question (a DNS query for the root's NS, an
// NTP client request, a NetBIOS node status, an SNMPv3 engine discovery
// without any credential, an SSDP search, an mDNS service query), or an
// empty datagram on any other port. An answer means "open"; an ICMP port
// unreachable means "closed"; silence makes no claim (UDP cannot tell
// "filtered" from "open and quiet").
//
// It never sends a credential (the SNMP probe is the v3 discovery an agent
// answers before any authentication; the factory-default community is the
// separate L3 engine snmpaudit), never a write, never a second datagram to
// the same port.
package udpdiscovery

import (
	"github.com/SamGhosted/SENTINEL/ghost/internal/engines/netinv"
	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
	"github.com/SamGhosted/SENTINEL/ghost/internal/orchestrator"
	"github.com/SamGhosted/SENTINEL/ghost/internal/policy"
)

const (
	Name         = "udpdiscovery"
	Version      = "0.1.0"
	Technique    = "udp-service-discovery"
	ReportFormat = "ghost.udpdiscovery.v1"
)

// DefaultPorts are the UDP services a small company most often exposes by
// mistake.
var DefaultPorts = []int{53, 123, 137, 161, 1900, 5353}

type Config = netinv.Config

func spec() netinv.Spec {
	return netinv.Spec{
		Name: Name, Version: Version, Technique: Technique, ReportFormat: ReportFormat,
		DefaultPorts: DefaultPorts, Level: model.L2, Network: "udp", FragileSafe: true, RunIDPrefix: "udp",
		Justification: "UDP service discovery: one harmless protocol question per port, no credential, no write",
		Impact: "one small datagram per address and port (DNS root NS query, NTP client request, NetBIOS node status, " +
			"SNMPv3 engine discovery without credentials, SSDP search, mDNS service query, or an empty datagram); " +
			"no credential, no write, never a second datagram to the same port; paced by the token's rate",
	}
}

func New(cfg Config) *netinv.Engine { return netinv.New(spec(), cfg, probe) }

func Catalog() map[string]policy.TechniqueInfo { return New(Config{}).Catalog() }

func Factory(cfg Config) func(*netinv.Controller) orchestrator.Engine {
	return func(c *netinv.Controller) orchestrator.Engine {
		if c != nil {
			cfg.Egress = c
		}
		return New(cfg)
	}
}

func Register(s interface {
	PutTechnique(engine, technique string, info policy.TechniqueInfo)
}) {
	New(Config{}).Register(s)
}

// Service is what answered on one UDP port.
type Service struct {
	Port       int    `json:"port"`
	Protocol   string `json:"protocol"` // "udp"
	Service    string `json:"service,omitempty"`
	Identified bool   `json:"identified"`
	Detail     string `json:"detail,omitempty"`
}
