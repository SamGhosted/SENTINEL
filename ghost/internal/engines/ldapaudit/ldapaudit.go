// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

// Package ldapaudit is GHOST's read-only LDAP directory inventory engine
// (catalog entry "ldap-exposure-inventory", docs/ghost/TODO-FINALISATION.md
// §A). It performs, per address and declared port, one credential-less
// RootDSE query: an anonymous LDAPv3 bind (no name, no password) and a
// base-object search of the empty DN for the directory's own published
// capabilities (supported versions, SASL mechanisms, extensions, controls,
// naming contexts). It authenticates with no credentials, writes nothing to
// the directory, and reads only what the server advertises about itself; the
// connection is then closed.
//
// It records, as findings: a directory that lets an anonymous client read its
// contents (information disclosure), a plaintext service that does not offer
// StartTLS (no transport-security option), and support for the obsolete
// LDAPv2. A healthy directory yields no finding.
package ldapaudit

import (
	"github.com/SamGhosted/SENTINEL/ghost/internal/engines/netinv"
	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
	"github.com/SamGhosted/SENTINEL/ghost/internal/orchestrator"
	"github.com/SamGhosted/SENTINEL/ghost/internal/policy"
)

const (
	Name         = "ldapaudit"
	Version      = "0.1.0"
	Technique    = "ldap-inventory"
	ReportFormat = "ghost.ldapaudit.v1"
)

// Config is the engine's configuration (bounds and egress), shared with the
// netinv skeleton.
type Config = netinv.Config

// defaultPorts are LDAP's and the global-catalog plaintext ports.
var defaultPorts = []int{389, 3268}

func spec() netinv.Spec {
	return netinv.Spec{
		Name: Name, Version: Version, Technique: Technique, ReportFormat: ReportFormat,
		DefaultPorts: defaultPorts, Level: model.L2, Network: "tcp", FragileSafe: false, RunIDPrefix: "ldapi",
		Impact: "one anonymous, credential-less RootDSE query per address and port (RFC 4511/4512), " +
			"read-only, nothing written to the directory; paced by the token's rate; not for fragile assets",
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

// Service is what one RootDSE query found on one port.
type Service struct {
	Port     int    `json:"port"`
	Protocol string `json:"protocol"` // "tcp"

	Identified           bool `json:"identified"` // an LDAP bind response was read
	AnonymousBindAllowed bool `json:"anonymous_bind_allowed"`
	BindResultCode       int  `json:"bind_result_code"`
	// CapabilitiesRead is true once the RootDSE search returned an entry: the
	// capability fields below are then meaningful, and only then is any
	// weakness about them asserted.
	CapabilitiesRead   bool     `json:"capabilities_read"`
	SupportedVersions  []string `json:"supported_versions,omitempty"`
	SASLMechanisms     []string `json:"sasl_mechanisms,omitempty"`
	Extensions         []string `json:"extensions,omitempty"`
	StartTLSAdvertised bool     `json:"starttls_advertised"`
	ControlCount       int      `json:"control_count,omitempty"`
	NamingContextCount int      `json:"naming_context_count,omitempty"`
	Note               string   `json:"note,omitempty"`
}
