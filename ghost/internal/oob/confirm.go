// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package oob

import (
	"strings"

	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
)

// DefaultWitnessParam is the request parameter that carries the witness host.
// It mirrors webactive's ParamOOBWitness without importing that engine, so the
// collector stays independent of any one engine.
const DefaultWitnessParam = "oob_witness"

// Confirmer implements orchestrator.InteractionConfirmer over a Registry: it
// reads the witness host a request carries, recovers the correlation token and
// reports whether the collector observed an interaction for it. It confirms
// nothing on its own — it only reads what receivers already recorded.
type Confirmer struct {
	Reg          *Registry
	WitnessParam string // defaults to DefaultWitnessParam when empty
}

// NewConfirmer builds a confirmer over reg.
func NewConfirmer(reg *Registry) *Confirmer { return &Confirmer{Reg: reg} }

// ConfirmFor reports the correlation token and whether an interaction was
// observed for req. applies is false when req carries no (valid) witness.
func (c *Confirmer) ConfirmFor(req model.ActionRequest) (token string, confirmed bool, applies bool) {
	if c == nil || c.Reg == nil {
		return "", false, false
	}
	key := c.WitnessParam
	if key == "" {
		key = DefaultWitnessParam
	}
	tok, ok := TokenFromWitness(req.Params[key])
	if !ok {
		return "", false, false
	}
	return tok, c.Reg.Confirmed(tok), true
}

// TokenFromWitness recovers the correlation token from a witness host
// ("<token>.<domain>"): the leftmost label, validated by shape. It returns
// ok=false when the host carries no well-formed token.
func TokenFromWitness(host string) (string, bool) {
	host = strings.ToLower(strings.TrimSpace(strings.TrimSuffix(host, ".")))
	if host == "" {
		return "", false
	}
	label := host
	if i := strings.IndexByte(host, '.'); i >= 0 {
		label = host[:i]
	}
	if !looksLikeToken(label) {
		return "", false
	}
	return label, true
}
