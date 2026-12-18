// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package autorun

import (
	"strconv"
	"strings"

	"github.com/SamGhosted/SENTINEL/ghost/internal/engines/active"
	"github.com/SamGhosted/SENTINEL/ghost/internal/engines/discovery"
	"github.com/SamGhosted/SENTINEL/ghost/internal/engines/fingerprint"
	"github.com/SamGhosted/SENTINEL/ghost/internal/engines/investigate"
	"github.com/SamGhosted/SENTINEL/ghost/internal/engines/webcheck"
	"github.com/SamGhosted/SENTINEL/ghost/internal/finding"
	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
)

// Phases, in execution order.
const (
	PhaseRecon            = "reconnaissance"
	PhaseConfirmation     = "exposure-confirmation"
	PhaseConformity       = "web-conformity"
	PhaseCharacterization = "characterization"
)

// MaxLevel is the highest level the Runner will ever run at. Level 5 is out
// of reach whatever the mandate grants.
const MaxLevel = model.L4

// Spec describes one engine technique the Runner may chain. It is data, not
// behaviour: the Runner plans and submits through the guard in the same way
// for every Spec.
type Spec struct {
	Engine    string
	Technique string
	Level     model.Level
	Phase     string
	// Params builds the engine parameters from the declaration. ok is false
	// when the declaration gives this step nothing to do (the step is then
	// reported as skipped).
	Params func(d Declaration) (params map[string]string, ok bool)
	// Findings adapts the engine's evidence to the common representation.
	Findings func(evidence []byte) (finding.Batch, error)
}

// DefaultSpecs is the chain of existing engines, in execution order.
func DefaultSpecs() []Spec {
	return []Spec{
		{Engine: discovery.Name, Technique: discovery.Technique, Level: model.L2, Phase: PhaseRecon,
			Params: func(d Declaration) (map[string]string, bool) {
				p := map[string]string{}
				if len(d.Ports) > 0 {
					p["ports"] = joinPorts(d.Ports)
				}
				return p, true
			}, Findings: discovery.Findings},
		{Engine: fingerprint.Name, Technique: fingerprint.Technique, Level: model.L2, Phase: PhaseRecon,
			Params: func(d Declaration) (map[string]string, bool) {
				if len(d.Ports) == 0 {
					return nil, false
				}
				kind := "http"
				if d.Scheme == "https" {
					kind = "tls"
				}
				probes := make([]string, len(d.Ports))
				for i, port := range d.Ports {
					probes[i] = strconv.Itoa(port) + "=" + kind
				}
				return map[string]string{"ports": joinPorts(d.Ports), fingerprint.ParamProbes: strings.Join(probes, ",")}, true
			}, Findings: fingerprint.Findings},
		{Engine: active.Name, Technique: active.TechniqueExposedResource, Level: model.L3, Phase: PhaseConfirmation,
			Params: func(d Declaration) (map[string]string, bool) {
				if d.ActivePaths == "" {
					return nil, false
				}
				return withPorts(d, map[string]string{active.ParamPaths: d.ActivePaths}), true
			}, Findings: active.Findings},
		{Engine: webcheck.Name, Technique: webcheck.TechniqueWebExposure, Level: model.L3, Phase: PhaseConformity,
			Params: func(d Declaration) (map[string]string, bool) {
				if d.WebPaths == "" && d.RedirectParams == "" && d.ReflectParams == "" && d.ErrorParams == "" && d.SQLTimeParams == "" {
					return nil, false
				}
				return withPorts(d, map[string]string{
					webcheck.ParamPaths: d.WebPaths, webcheck.ParamRedirectParams: d.RedirectParams,
					webcheck.ParamReflectParams: d.ReflectParams, webcheck.ParamErrorParams: d.ErrorParams,
					webcheck.ParamSQLTimeParams: d.SQLTimeParams,
				}), true
			}, Findings: webcheck.Findings},
		{Engine: investigate.Name, Technique: investigate.TechniqueResourceCharacterization, Level: model.L4, Phase: PhaseCharacterization,
			Params: func(d Declaration) (map[string]string, bool) {
				if d.InvestigatePaths == "" || d.Signatures == "" {
					return nil, false
				}
				return withPorts(d, map[string]string{investigate.ParamPaths: d.InvestigatePaths, investigate.ParamSignatures: d.Signatures}), true
			}, Findings: investigate.Findings},
	}
}

func withPorts(d Declaration, p map[string]string) map[string]string {
	if len(d.Ports) > 0 {
		p["ports"] = joinPorts(d.Ports)
	}
	return p
}

func joinPorts(ps []int) string {
	s := make([]string, len(ps))
	for i, p := range ps {
		s[i] = strconv.Itoa(p)
	}
	return strings.Join(s, ",")
}
