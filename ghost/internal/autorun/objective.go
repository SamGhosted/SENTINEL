// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package autorun

import (
	"errors"
	"fmt"
	"regexp"
	"strings"

	"github.com/SamGhosted/SENTINEL/ghost/internal/attackpath"
	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
)

// Bounds on one run.
const (
	maxTargets  = 16
	maxSteps    = 64 // planned requests over the whole run
	maxPorts    = 64
	maxParamLen = 4096
	maxBindings = 200
	maxIdentity = 32 << 20
)

var idRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

// operatorRe accepts the operator identities world.json declares, e-mail
// addresses included ("sam@labo.local"): with idRe alone, autorun refused
// every operator of the lab configuration (lab correction C22).
var operatorRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._@+-]{0,127}$`)

// Declaration is the operator's declaration for the engines: what to look at,
// in the engines' own parameter formats. An engine whose declaration is empty
// is skipped, never guessed.
type Declaration struct {
	Ports  []int
	Scheme string // "http" (default) or "https"
	// Host overrides the Host header / TLS server name of web requests.
	Host string
	// RateRPS is the connection rate asked of the engines (default 20).
	RateRPS int

	ActivePaths                                string // comma-separated paths (active)
	WebPaths                                   string // comma-separated paths (webcheck)
	RedirectParams, ReflectParams, ErrorParams string // "/path:param,..." (webcheck)
	SQLTimeParams                              string // "/path:param,..." time-based SQL injection (webcheck, E27)
	InvestigatePaths, Signatures               string // investigate (L4 only)
}

// Objective is what the Runner is asked to assess.
type Objective struct {
	// MandateID and RequestedBy identify the signed mandate and the operator
	// (an operator of that mandate: the decision point checks it).
	MandateID   string
	RequestedBy string
	// Targets are asset identifiers as the engines take them ("192.0.2.3/32").
	Targets []string
	// MaxLevel is the highest level the mandate grants. The Runner plans
	// nothing above it, and never above MaxLevel (L4).
	MaxLevel model.Level
	// Campaign is the announced campaign frame (§12.1): its ID and the
	// techniques it covers. From L3 up, a technique outside it is not planned.
	CampaignID         string
	CampaignTechniques []string
	Declaration        Declaration
	// RunID makes planned request identifiers unique per run.
	RunID string
	Title string
	// Identities is an optional client identity export (idgraph format);
	// Bindings say which identity runs on which host. With both, the
	// exposures found are related to escalation paths, offline.
	Identities []byte
	Bindings   []attackpath.Binding
}

// ErrObjective marks a malformed objective.
var ErrObjective = errors.New("autorun: invalid objective")

func (o Objective) validate() error {
	bad := func(format string, a ...any) error {
		return fmt.Errorf("%w: %s", ErrObjective, fmt.Sprintf(format, a...))
	}
	if !idRe.MatchString(o.MandateID) || !operatorRe.MatchString(o.RequestedBy) {
		return bad("mandate and operator identifiers are required")
	}
	if !o.MaxLevel.Valid() || o.MaxLevel > MaxLevel {
		return bad("max level must be between L1 and %s", MaxLevel)
	}
	if n := len(o.Targets); n == 0 || n > maxTargets {
		return bad("need 1 to %d targets", maxTargets)
	}
	seen := map[string]bool{}
	for _, t := range o.Targets {
		if t == "" || len(t) > 255 || strings.ContainsAny(t, " \t\r\n\x00") || seen[t] {
			return bad("invalid or duplicate target")
		}
		seen[t] = true
	}
	if o.RunID != "" && !idRe.MatchString(o.RunID) {
		return bad("invalid run id")
	}
	if o.CampaignID != "" && !idRe.MatchString(o.CampaignID) {
		return bad("invalid campaign id")
	}
	d := o.Declaration
	if len(d.Ports) > maxPorts {
		return bad("more than %d ports", maxPorts)
	}
	for _, p := range d.Ports {
		if p < 1 || p > 65535 {
			return bad("port out of range")
		}
	}
	if d.Scheme != "" && d.Scheme != "http" && d.Scheme != "https" {
		return bad("scheme must be http or https")
	}
	if d.RateRPS < 0 || d.RateRPS > 100 {
		return bad("rate out of range")
	}
	for _, s := range []string{d.Host, d.ActivePaths, d.WebPaths, d.RedirectParams, d.ReflectParams, d.ErrorParams, d.SQLTimeParams, d.InvestigatePaths, d.Signatures} {
		if len(s) > maxParamLen {
			return bad("declaration too long")
		}
	}
	if len(o.Identities) > maxIdentity || len(o.Bindings) > maxBindings {
		return bad("identity export or bindings too large")
	}
	if (len(o.Identities) == 0) != (len(o.Bindings) == 0) {
		return bad("identities and bindings go together")
	}
	return nil
}
