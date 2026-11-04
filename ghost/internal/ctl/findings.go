package ctl

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"

	"github.com/SamGhosted/SENTINEL/ghost/internal/engines/cbom"
	"github.com/SamGhosted/SENTINEL/ghost/internal/engines/discovery"
	"github.com/SamGhosted/SENTINEL/ghost/internal/engines/passive"
	"github.com/SamGhosted/SENTINEL/ghost/internal/finding"
	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
)

// adapters maps an engine to its conversion of evidence into findings.
// An engine without an adapter simply yields no findings set.
var adapters = map[string]func([]byte) (finding.Batch, error){
	passive.Name:   passive.Findings,
	cbom.Name:      cbom.Findings,
	discovery.Name: discovery.Findings,
}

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
func findingsOf(req model.ActionRequest, evidence []byte) (*finding.Set, string) {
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
