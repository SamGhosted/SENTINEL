// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

// Package red is the red module: the authorized assessment engines and their
// registration (decision D21). Enabled by default.
package red

import (
	"encoding/json"

	"github.com/SamGhosted/SENTINEL/ghost/internal/app"
	"github.com/SamGhosted/SENTINEL/ghost/internal/engines/active"
	"github.com/SamGhosted/SENTINEL/ghost/internal/engines/cbom"
	"github.com/SamGhosted/SENTINEL/ghost/internal/engines/dbaudit"
	"github.com/SamGhosted/SENTINEL/ghost/internal/engines/detectcheck"
	"github.com/SamGhosted/SENTINEL/ghost/internal/engines/discovery"
	"github.com/SamGhosted/SENTINEL/ghost/internal/engines/fingerprint"
	"github.com/SamGhosted/SENTINEL/ghost/internal/engines/investigate"
	"github.com/SamGhosted/SENTINEL/ghost/internal/engines/ldapaudit"
	"github.com/SamGhosted/SENTINEL/ghost/internal/engines/passive"
	"github.com/SamGhosted/SENTINEL/ghost/internal/engines/remediate"
	"github.com/SamGhosted/SENTINEL/ghost/internal/engines/smbaudit"
	"github.com/SamGhosted/SENTINEL/ghost/internal/engines/snmpaudit"
	"github.com/SamGhosted/SENTINEL/ghost/internal/engines/sshaudit"
	"github.com/SamGhosted/SENTINEL/ghost/internal/engines/udpdiscovery"
	"github.com/SamGhosted/SENTINEL/ghost/internal/engines/webactive"
	"github.com/SamGhosted/SENTINEL/ghost/internal/engines/webcheck"
	"github.com/SamGhosted/SENTINEL/ghost/internal/finding"
	"github.com/SamGhosted/SENTINEL/ghost/internal/isolation"
	"github.com/SamGhosted/SENTINEL/ghost/internal/modules"
	"github.com/SamGhosted/SENTINEL/ghost/internal/policy"
	"github.com/SamGhosted/SENTINEL/ghost/internal/skeptic"
)

// Module implements modules.Module.
type Module struct {
	// Isolation, when set, runs every engine's Execute in an isolated child
	// process without network access of its own (docs/ghost/ISOLATION.md).
	// Nil keeps the engines in the host process (tests, tools). A production
	// assembly sets it, with AllowDegraded false.
	Isolation *isolation.Config
}

func (Module) Name() modules.Name { return modules.Red }

// Engines are the engine names owned by the module.
func (Module) Engines() []string {
	return []string{passive.Name, cbom.Name, discovery.Name, fingerprint.Name, active.Name, investigate.Name, detectcheck.Name, remediate.Name, sshaudit.Name, ldapaudit.Name, smbaudit.Name, dbaudit.Name, snmpaudit.Name, udpdiscovery.Name, webcheck.Name, webactive.Name}
}

func (Module) Activate() error { return nil }

// Register declares the techniques of every red engine to the decision point.
func (Module) Register(stores *policy.MemStore) {
	passive.Register(stores)
	cbom.Register(stores)
	discovery.Register(stores)
	fingerprint.Register(stores)
	active.Register(stores)
	investigate.Register(stores)
	detectcheck.Register(stores)
	remediate.Register(stores)
	sshaudit.Register(stores)
	ldapaudit.Register(stores)
	smbaudit.Register(stores)
	dbaudit.Register(stores)
	snmpaudit.Register(stores)
	udpdiscovery.Register(stores)
	webcheck.Register(stores)
	webactive.Register(stores)
}

// Factories builds the red engines, in a fixed order.
func (m Module) Factories() []app.EngineFactory {
	fs := []app.EngineFactory{
		passive.Factory, cbom.Factory(cbom.Config{}), discovery.Factory(discovery.Config{}),
		fingerprint.Factory(fingerprint.Config{}),
		active.Factory(active.Config{}), investigate.Factory(investigate.Config{}),
		detectcheck.Factory(detectcheck.Config{}), remediate.Factory(remediate.Config{}),
		sshaudit.Factory(sshaudit.Config{}), ldapaudit.Factory(ldapaudit.Config{}),
		smbaudit.Factory(smbaudit.Config{}), dbaudit.Factory(dbaudit.Config{}), snmpaudit.Factory(snmpaudit.Config{}), udpdiscovery.Factory(udpdiscovery.Config{}),
		webcheck.Factory(webcheck.Config{}),
		webactive.Factory(webactive.Config{}),
	}
	if m.Isolation != nil {
		opts := make([]json.RawMessage, len(fs)) // per engine, in the order above
		opts[1], _ = json.Marshal(cbomOptions{RootsPEM: systemRootsPEM()})
		for i, f := range fs {
			fs[i] = isolation.Factory(f, opts[i], *m.Isolation)
		}
	}
	return fs
}

// Findings maps each red engine to its conversion of evidence into findings
// (§13). The findings adapters belong to the module, like the engines. Each
// adapter is wrapped by the skeptic (researcher/skeptic/referee, D61): a
// confidence is only lowered by a certain refutation, before any finding is
// journaled or reported as "confirmed". The skeptic never raises confidence
// and never adds or drops a finding.
func (Module) Findings() map[string]func([]byte) (finding.Batch, error) {
	raw := map[string]func([]byte) (finding.Batch, error){
		passive.Name:      passive.Findings,
		cbom.Name:         cbom.Findings,
		discovery.Name:    discovery.Findings,
		fingerprint.Name:  fingerprint.Findings,
		active.Name:       active.Findings,
		investigate.Name:  investigate.Findings,
		detectcheck.Name:  detectcheck.Findings,
		remediate.Name:    remediate.Findings,
		sshaudit.Name:     sshaudit.Findings,
		ldapaudit.Name:    ldapaudit.Findings,
		smbaudit.Name:     smbaudit.Findings,
		dbaudit.Name:      dbaudit.Findings,
		snmpaudit.Name:    snmpaudit.Findings,
		udpdiscovery.Name: udpdiscovery.Findings,
		webcheck.Name:     webcheck.Findings,
		webactive.Name:    webactive.Findings,
	}
	reviewer := skeptic.NewReviewer()
	out := make(map[string]func([]byte) (finding.Batch, error), len(raw))
	for name, adapt := range raw {
		adapt := adapt
		out[name] = func(ev []byte) (finding.Batch, error) {
			b, err := adapt(ev)
			if err != nil {
				return b, err
			}
			b.Findings, _ = reviewer.Apply(b.Findings)
			return b, nil
		}
	}
	return out
}
