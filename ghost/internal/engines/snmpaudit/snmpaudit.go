// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

// Package snmpaudit is GHOST's SNMP default-community check (catalog entry
// "snmp-default-community-check", docs/ghost/INVENTAIRE-PROTOCOLES.md). Per
// address and declared port it sends exactly one SNMPv2c GET request for the
// single object sysDescr.0, using the well-known factory-default community
// string "public", and reads the reply.
//
// It is read-only: one GET, never a SET, never a walk; it reads one object —
// the device's own description — and nothing else. Because it tries a known
// default access string, it is a level 3 technique: it runs only inside an
// announced campaign (§12.1), like the other active conformity checks.
//
// Finding: a device that answers the default community (its management
// information is readable by anyone who can reach it). A device that stays
// silent yields nothing: SNMP gives no way to tell "no agent" from "community
// refused", and the engine does not claim either.
package snmpaudit

import (
	"github.com/SamGhosted/SENTINEL/ghost/internal/engines/netinv"
	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
	"github.com/SamGhosted/SENTINEL/ghost/internal/orchestrator"
	"github.com/SamGhosted/SENTINEL/ghost/internal/policy"
)

const (
	Name         = "snmpaudit"
	Version      = "0.1.0"
	Technique    = "snmp-default-community-check"
	ReportFormat = "ghost.snmpaudit.v1"

	// DefaultCommunity is the factory-default read community the check tries.
	// It is the only one: the engine holds no list and guesses nothing else.
	DefaultCommunity = "public"
)

// Config is the engine's configuration (bounds and egress).
type Config = netinv.Config

func spec() netinv.Spec {
	return netinv.Spec{
		Name: Name, Version: Version, Technique: Technique, ReportFormat: ReportFormat,
		DefaultPorts: []int{161}, Level: model.L3, Network: "udp", FragileSafe: false, RunIDPrefix: "snmpc",
		Justification: "read-only check of the factory-default SNMP community: one GET of sysDescr.0, no SET",
		Impact: "one SNMPv2c GET datagram per address and port for sysDescr.0 with the factory-default community \"public\"; " +
			"read-only (never a SET, never a walk); paced by the token's rate; announced campaign required; not for fragile assets",
	}
}

// New builds the engine.
func New(cfg Config) *netinv.Engine { return netinv.New(spec(), cfg, probe) }

// Catalog is the engine's technique for the decision point.
func Catalog() map[string]policy.TechniqueInfo { return New(Config{}).Catalog() }

// Factory binds the engine to the assembly's egress controller.
func Factory(cfg Config) func(*netinv.Controller) orchestrator.Engine {
	return func(c *netinv.Controller) orchestrator.Engine {
		if c != nil {
			cfg.Egress = c
		}
		return New(cfg)
	}
}

// Register records the engine's technique in a technique store.
func Register(s interface {
	PutTechnique(engine, technique string, info policy.TechniqueInfo)
}) {
	New(Config{}).Register(s)
}

// Service is what one GET found on one port.
type Service struct {
	Port     int    `json:"port"`
	Protocol string `json:"protocol"` // "udp"

	// Identified is true once a well-formed SNMP response to the engine's own
	// request was read: the agent accepted the default community.
	Identified               bool `json:"identified"`
	DefaultCommunityAccepted bool `json:"default_community_accepted"`
	// SysDescr is the device's own description (bounded, sanitized), when the
	// agent returned it.
	SysDescr    string `json:"sys_descr,omitempty"`
	ErrorStatus int    `json:"error_status,omitempty"`
}
