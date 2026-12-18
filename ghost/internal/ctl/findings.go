// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package ctl

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"

	"github.com/SamGhosted/SENTINEL/ghost/internal/finding"
	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
)

// adapter converts the evidence of one engine into findings. Adapters come
// from the enabled modules (D21): ctl imports no engine directly. An engine
// without an adapter simply yields no findings set.
type adapter = func([]byte) (finding.Batch, error)

// requestBasis identifies the demand without its identity or time, so that
// replaying the same demand gives the same value (re-test, §13). The
// justification and requester are left out for the same reason.
func requestBasis(req model.ActionRequest) string {
	targets := append([]string(nil), req.Targets...)
	sort.Strings(targets)
	params := req.Params
	if len(params) == 0 {
		params = nil // absent and empty are the same demand
	}
	b, _ := json.Marshal(struct {
		Engine, Technique string
		Level             int
		Targets           []string
		Params            map[string]string
	}{req.Engine, req.Technique, int(req.Level), targets, params})
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// findingsOf converts the evidence of an executed request. It returns nil, ""
// when the engine has no adapter; a conversion error is returned as text and
// never fails the request, which is already executed and journaled.
func findingsOf(adapters map[string]adapter, req model.ActionRequest, evidence []byte) (*finding.Set, string) {
	adapt, ok := adapters[req.Engine]
	if !ok {
		return nil, ""
	}
	batch, err := adapt(evidence)
	if err != nil {
		return nil, truncate(fmt.Sprintf("findings not produced: %v", err))
	}
	set, err := finding.NewSet(finding.Source{
		Engine: req.Engine, Technique: req.Technique, Targets: req.Targets, Basis: requestBasis(req),
	}, batch)
	if err != nil {
		return nil, truncate(fmt.Sprintf("findings not produced: %v", err))
	}
	return &set, ""
}
