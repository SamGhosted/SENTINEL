// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package ctl

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/finding"
	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
)

// LevelJSON is a model.Level written "L2" or 2 on input and "L2" on output.
type LevelJSON model.Level

func (l LevelJSON) MarshalJSON() ([]byte, error) { return json.Marshal(model.Level(l).String()) }

func (l *LevelJSON) UnmarshalJSON(b []byte) error {
	s := strings.TrimSpace(string(b))
	s = strings.Trim(s, `"`)
	s = strings.TrimPrefix(strings.ToUpper(s), "L")
	n, err := strconv.Atoi(s)
	if err != nil || !model.Level(n).Valid() {
		return errors.New(`level must be "L1".."L5" (or 1..5)`)
	}
	*l = LevelJSON(n)
	return nil
}

// RequestJSON is the operator-facing form of a model.ActionRequest.
//
// ID and CreatedAt are filled by the server when absent. They are part of the
// request digest that approvals are bound to: to submit again a request that
// awaited approval, send back the request echoed in the answer unchanged.
type RequestJSON struct {
	ID            string            `json:"id,omitempty"`
	Mandate       string            `json:"mandate"`
	Engine        string            `json:"engine"`
	Technique     string            `json:"technique"`
	As            string            `json:"as,omitempty"` // requester; the CLI -as flag fills it
	Targets       []string          `json:"targets"`
	Params        map[string]string `json:"params,omitempty"`
	Level         LevelJSON         `json:"level"`
	Justification string            `json:"justification"`
	CreatedAt     *time.Time        `json:"created_at,omitempty"`
}

// Check refuses a request the decoder accepted but the protocol does not: a
// missing level (JSON leaves it at zero, which is no level).
func (r RequestJSON) Check() error {
	if !model.Level(r.Level).Valid() {
		return errors.New(`level is required: "L1".."L5" (or 1..5)`)
	}
	return nil
}

// Action converts to the core type, filling ID and CreatedAt when absent.
func (r RequestJSON) Action(now time.Time, newID func() string) model.ActionRequest {
	id, at := r.ID, now.UTC().Truncate(time.Second)
	if id == "" {
		id = newID()
	}
	if r.CreatedAt != nil {
		at = r.CreatedAt.UTC()
	}
	return model.ActionRequest{
		ID: id, MandateID: r.Mandate, Engine: r.Engine, Technique: r.Technique, RequestedBy: r.As,
		Targets: append([]string(nil), r.Targets...), Params: cloneMap(r.Params), Level: model.Level(r.Level),
		Justification: r.Justification, CreatedAt: at,
	}
}

// RequestOf is the inverse of Action.
func RequestOf(a model.ActionRequest) RequestJSON {
	at := a.CreatedAt
	return RequestJSON{
		ID: a.ID, Mandate: a.MandateID, Engine: a.Engine, Technique: a.Technique, As: a.RequestedBy,
		Targets: append([]string(nil), a.Targets...), Params: cloneMap(a.Params), Level: LevelJSON(a.Level),
		Justification: a.Justification, CreatedAt: &at,
	}
}

// cloneMap copies m. An empty map is nil: the request digest encodes the two
// differently, and the echo (omitempty) would turn one into the other.
func cloneMap(m map[string]string) map[string]string {
	if len(m) == 0 {
		return nil
	}
	out := make(map[string]string, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

// DecisionJSON is a model.Decision for display.
type DecisionJSON struct {
	Outcome       string    `json:"outcome"`
	Reasons       []string  `json:"reasons"`
	PolicyVersion string    `json:"policy_version"`
	RequestDigest string    `json:"request_digest"`
	DecidedAt     time.Time `json:"decided_at"`
}

func decisionOf(d model.Decision) DecisionJSON {
	return DecisionJSON{
		Outcome: string(d.Outcome), Reasons: append([]string{}, d.Reasons...), PolicyVersion: d.PolicyVersion,
		RequestDigest: hex.EncodeToString(d.RequestDigest[:]), DecidedAt: d.DecidedAt,
	}
}

// ApprovalJSON is what an approver sees and the approvals collected so far.
type ApprovalJSON struct {
	Digest         string   `json:"request_digest"`
	Risk           string   `json:"risk,omitempty"`
	Impact         string   `json:"impact,omitempty"`
	Rollback       string   `json:"rollback,omitempty"`
	Targets        []string `json:"targets"`
	Technique      string   `json:"technique"`
	RequestedBy    string   `json:"requested_by"`
	RequiredTotal  int      `json:"required_total"`
	RequiredClient int      `json:"required_client"`
	Granted        int      `json:"granted"`
	GrantedClient  int      `json:"granted_client"`
	ApprovedBy     []string `json:"approved_by"`
	Refused        bool     `json:"refused"`
	Halted         bool     `json:"halted"`
	Satisfied      bool     `json:"satisfied"`
	// NextStep tells the operator what to do next.
	NextStep string `json:"next_step,omitempty"`
}

// SubmitResult is the answer of the "submit" operation.
type SubmitResult struct {
	Status   string        `json:"status"` // executed | denied | awaiting_approval
	Request  RequestJSON   `json:"request"`
	Decision DecisionJSON  `json:"decision"`
	Approval *ApprovalJSON `json:"approval,omitempty"`
	Result   *ResultJSON   `json:"result,omitempty"`
}

// ResultJSON is the engine output. Evidence is the engine's report; only its
// SHA-256 reached the ledger.
type ResultJSON struct {
	Summary        string          `json:"summary"`
	Evidence       json.RawMessage `json:"evidence,omitempty"`
	EvidenceText   string          `json:"evidence_text,omitempty"`
	EvidenceSHA256 string          `json:"evidence_sha256"`
	// Findings is the common form of the results (§13), added next to the
	// engine's own evidence, which is unchanged.
	Findings      *finding.Set `json:"findings,omitempty"`
	FindingsError string       `json:"findings_error,omitempty"`
}

func resultOf(summary string, evidence []byte, sum string) *ResultJSON {
	r := &ResultJSON{Summary: summary, EvidenceSHA256: sum}
	switch {
	case len(evidence) == 0:
	case json.Valid(evidence):
		r.Evidence = json.RawMessage(bytes.TrimSpace(evidence))
	default:
		r.EvidenceText = string(evidence)
	}
	return r
}

// TechniqueJSON, EngineJSON: the engine catalog.
type TechniqueJSON struct {
	Name     string `json:"name"`
	MinLevel string `json:"min_level"`
	Impact   string `json:"impact"`
	// Params are the parameters the technique reads (C10): a form asks for
	// the required ones before sending.
	Params []ParamJSON `json:"params,omitempty"`
	// DefaultPorts are the ports a request gets without a "ports"
	// parameter. Empty: the request must set "ports" (C10).
	DefaultPorts []int `json:"default_ports,omitempty"`
}

// ParamJSON is one parameter of a technique (orchestrator.Param).
type ParamJSON struct {
	Name     string `json:"name"`
	Required bool   `json:"required,omitempty"`
	Group    string `json:"group,omitempty"`
	Example  string `json:"example,omitempty"`
}

type EngineJSON struct {
	Name       string          `json:"name"`
	Version    string          `json:"version"`
	Techniques []TechniqueJSON `json:"techniques"`
}

// MandateInfo summarizes a published mandate.
type MandateInfo struct {
	ID        string    `json:"id"`
	OrgID     string    `json:"org"`
	Version   int       `json:"version"`
	MaxLevel  string    `json:"max_level"`
	AssetIDs  []string  `json:"assets"`
	NotBefore time.Time `json:"not_before"`
	NotAfter  time.Time `json:"not_after"`
	Suspended bool      `json:"suspended"`
	Active    bool      `json:"active"`
}

// ApprovalRequest is the payload of the approval operations.
type ApprovalRequest struct {
	Request RequestJSON `json:"request"`
	Reason  string      `json:"reason,omitempty"` // refusal
	// KeyID and Signature carry the approver's Ed25519 signature over
	// approval.ApprovalSigningMessage (standard base64). Required at L4 and
	// above once world.json declares approval_keys.
	KeyID     string `json:"key_id,omitempty"`
	Signature string `json:"signature,omitempty"`
}

// KillRequest is the payload of the "kill" operation.
type KillRequest struct {
	Scope string `json:"scope"` // mandate | organisation | instance
	ID    string `json:"id,omitempty"`
}

// VerifyResult is the answer of the "verify" operation.
type VerifyResult struct {
	Valid       bool   `json:"valid"`
	Entries     uint64 `json:"entries"`
	Checkpoints int    `json:"checkpoints"`
	Ledger      string `json:"ledger"`
	PublicKey   string `json:"public_key"`
	Command     string `json:"ghost_verify"`
	Error       string `json:"error,omitempty"`
}
