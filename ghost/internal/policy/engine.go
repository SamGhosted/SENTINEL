package policy

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	cedar "github.com/cedar-policy/cedar-go"

	"github.com/SamGhosted/SENTINEL/ghost/internal/audit"
	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
)

const (
	// DefaultTokenTTL is the lifetime of an execution token unless configured.
	DefaultTokenTTL = 5 * time.Minute
	maxTargets      = 1024
	actor           = "ghost.pdp"
)

// Config injects everything the engine depends on. All fields except
// TokenTTL are required.
type Config struct {
	Mandates      MandateStore
	Assets        AssetStore
	Approvals     ApprovalStore
	Operators     OperatorStore
	Techniques    TechniqueCatalog
	Deconfliction DeconflictionStore
	Candidates    CandidateSink
	KillSwitch    KillSwitch
	Resolver      Resolver
	Clock         Clock
	Ledger        audit.Ledger
	SigningKey    ed25519.PrivateKey
	TokenTTL      time.Duration // default DefaultTokenTTL
}

// Engine is the single decision point. It holds no state of its own.
type Engine struct {
	cfg   Config
	pols  *policySets
	keyID string
}

var _ DecisionPoint = (*Engine)(nil)

func New(cfg Config) (*Engine, error) {
	switch {
	case cfg.Mandates == nil, cfg.Assets == nil, cfg.Approvals == nil, cfg.Operators == nil,
		cfg.Techniques == nil, cfg.Deconfliction == nil, cfg.Candidates == nil,
		cfg.KillSwitch == nil, cfg.Resolver == nil, cfg.Clock == nil, cfg.Ledger == nil:
		return nil, errors.New("policy: every store, the resolver, clock, kill switch and ledger are required")
	case len(cfg.SigningKey) != ed25519.PrivateKeySize:
		return nil, errors.New("policy: invalid Ed25519 signing key")
	}
	if cfg.TokenTTL <= 0 {
		cfg.TokenTTL = DefaultTokenTTL
	}
	pols, err := loadPolicies()
	if err != nil {
		return nil, err
	}
	pub := cfg.SigningKey.Public().(ed25519.PublicKey)
	return &Engine{cfg: cfg, pols: pols, keyID: KeyID(pub)}, nil
}

// PolicyVersion is the hash of the embedded policy files.
func (e *Engine) PolicyVersion() string { return e.pols.version }

// KeyID identifies the token signing key.
func (e *Engine) KeyID() string { return e.keyID }

// evaluation is the outcome of one pass over the rules, before journaling.
type evaluation struct {
	decision   model.Decision
	mandate    model.Mandate
	assets     []model.Asset // one per request target, same order; set when found
	info       TechniqueInfo
	candidates []Candidate
	internal   string // infrastructure error detail, journaled but not in Reasons
}

func canonical(s string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(s)), ".")
}

// Decide evaluates req and journals the decision before returning it. If the
// ledger cannot record it, no authorization is returned (fail closed, §5).
func (e *Engine) Decide(ctx context.Context, req model.ActionRequest) (model.Decision, error) {
	ev := e.evaluate(ctx, req)

	data := e.auditData(req, ev.decision)
	if ev.internal != "" {
		data["error"] = ev.internal
	}
	if len(ev.candidates) > 0 {
		ids := make([]string, 0, len(ev.candidates))
		for _, c := range ev.candidates {
			ids = append(ids, truncate(c.Identifier))
			if err := e.cfg.Candidates.Candidate(ctx, c); err != nil {
				data["candidate_error"] = err.Error()
			}
		}
		b, _ := json.Marshal(ids)
		data["candidates"] = string(b)
	}
	if _, err := e.cfg.Ledger.Append(ctx, audit.Event{
		Time: ev.decision.DecidedAt, Actor: actor, Kind: "decision",
		MandateID: req.MandateID, RequestID: req.ID, Data: data,
	}); err != nil {
		return refusal(req, e.pols.version, ev.decision.DecidedAt, "audit_unavailable: decision could not be journaled"),
			fmt.Errorf("policy: journaling decision: %w", err)
	}
	return ev.decision, nil
}

func refusal(req model.ActionRequest, version string, at time.Time, reasons ...string) model.Decision {
	return model.Decision{
		RequestID: req.ID, RequestDigest: req.Digest(), Outcome: model.Deny,
		Reasons: reasons, PolicyVersion: version, DecidedAt: at,
	}
}

func (e *Engine) auditData(req model.ActionRequest, d model.Decision) map[string]string {
	digest := hex.EncodeToString(d.RequestDigest[:])
	targets, _ := json.Marshal(truncateAll(req.Targets))
	return map[string]string{
		"outcome":        string(d.Outcome),
		"reasons":        strings.Join(d.Reasons, "; "),
		"policy_version": d.PolicyVersion,
		"request_digest": digest,
		"level":          req.Level.String(),
		"engine":         truncate(req.Engine),
		"technique":      truncate(req.Technique),
		"requested_by":   truncate(req.RequestedBy),
		"targets":        string(targets),
	}
}

func truncate(s string) string {
	if len(s) > 256 {
		return s[:256] + "…"
	}
	return s
}

func truncateAll(in []string) []string {
	out := make([]string, len(in))
	for i, s := range in {
		out[i] = truncate(s)
	}
	return out
}

// evaluate gathers facts (Go), then lets the Cedar rules decide. It has no
// side effects, so IssueToken can run it again.
func (e *Engine) evaluate(ctx context.Context, req model.ActionRequest) (ev evaluation) {
	now := e.cfg.Clock.Now()
	ev.decision = model.Decision{
		RequestID: req.ID, RequestDigest: req.Digest(), Outcome: model.Deny,
		PolicyVersion: e.pols.version, DecidedAt: now,
	}
	fail := func(reason string, err error) evaluation {
		ev.decision.Outcome = model.Deny
		ev.decision.Reasons = []string{reason}
		if err != nil {
			ev.internal = err.Error()
		}
		return ev
	}

	m, err := e.cfg.Mandates.Mandate(ctx, req.MandateID)
	if errors.Is(err, ErrNotFound) {
		return fail("mandate_unknown: no such mandate", nil)
	} else if err != nil {
		return fail("store_error: mandate store unavailable", err)
	}
	ev.mandate = m

	killed, err := e.cfg.KillSwitch.Engaged(ctx, m.OrgID)
	if err != nil {
		return fail("store_error: kill switch state unavailable", err)
	}
	isOp, err := e.cfg.Operators.IsOperator(ctx, m.ID, req.RequestedBy)
	if err != nil {
		return fail("store_error: operator store unavailable", err)
	}

	// Targets: scope, exclusions, fragility, ownership proofs.
	excluded := map[string]bool{}
	for _, x := range m.Exclusions {
		excluded[canonical(x)] = true
	}
	inMandate := map[string]bool{}
	for _, id := range m.AssetIDs {
		inMandate[id] = true
	}
	var outOfScope, excludedN, fragile, noProof int
	ev.assets = make([]model.Asset, len(req.Targets))
	for i, t := range req.Targets {
		a, err := e.cfg.Assets.AssetByIdentifier(ctx, m.OrgID, t)
		if errors.Is(err, ErrNotFound) {
			outOfScope++
			ev.candidates = append(ev.candidates, e.candidate(req, m, t, "unknown asset for this organisation", now))
			continue
		} else if err != nil {
			return fail("store_error: asset store unavailable", err)
		}
		ev.assets[i] = a
		if excluded[canonical(t)] || excluded[canonical(a.Identifier)] || excluded[a.ID] {
			excludedN++
			continue
		}
		if a.OrgID != m.OrgID || !inMandate[a.ID] {
			outOfScope++
			ev.candidates = append(ev.candidates, e.candidate(req, m, t, "asset not covered by the mandate", now))
			continue
		}
		if a.Fragile {
			fragile++
		}
		if req.Level >= model.L2 {
			proofs, err := e.cfg.Assets.Proofs(ctx, a.ID)
			if err != nil {
				return fail("store_error: ownership proofs unavailable", err)
			}
			if !anyValidProof(proofs, a.ID, now) {
				noProof++
			}
		}
	}

	// Technique declaration.
	var info TechniqueInfo
	known := true
	if info, err = e.cfg.Techniques.Technique(ctx, req.Engine, req.Technique); errors.Is(err, ErrNotFound) {
		known = false
	} else if err != nil {
		return fail("store_error: technique catalogue unavailable", err)
	}
	ev.info = info
	forbiddenTech := false
	for _, f := range m.Rules.ForbiddenTechniques {
		if strings.EqualFold(strings.TrimSpace(f), strings.TrimSpace(req.Technique)) {
			forbiddenTech = true
		}
	}

	// Rate.
	var requestedRate int64
	rateInvalid := false
	if v, ok := req.Params["rate_rps"]; ok {
		n, err := strconv.ParseInt(v, 10, 32)
		if err != nil || n < 0 {
			rateInvalid = true
		} else {
			requestedRate = n
		}
	}

	// L3: deconfliction; L3+: approvals.
	deconflicted := false
	approvals, clientApprovals := 0, 0
	if req.Level >= model.L3 {
		kind := NotifySOC
		if m.Rules.BlindTest {
			kind = NotifyClientOfficer
		}
		if deconflicted, err = e.cfg.Deconfliction.Notified(ctx, m.ID, campaignID(req), kind); err != nil {
			return fail("store_error: deconfliction store unavailable", err)
		}
		list, err := e.cfg.Approvals.Approvals(ctx, ev.decision.RequestDigest)
		if err != nil {
			return fail("store_error: approval store unavailable", err)
		}
		approvals, clientApprovals = countApprovals(list, req, now)
	}

	cctx := cedar.NewRecord(cedar.RecordMap{
		"requestValid":         cedar.Boolean(req.Level.Valid() && req.ID != "" && len(req.Targets) > 0 && len(req.Targets) <= maxTargets),
		"killSwitchEngaged":    cedar.Boolean(killed),
		"mandateSuspended":     cedar.Boolean(m.Suspended),
		"operatorAuthorised":   cedar.Boolean(isOp),
		"excludedTargets":      cedar.Long(excludedN),
		"outOfScopeTargets":    cedar.Long(outOfScope),
		"targetsWithoutProof":  cedar.Long(noProof),
		"level":                cedar.Long(req.Level),
		"mandateMaxLevel":      cedar.Long(m.MaxLevel),
		"mandateActive":        cedar.Boolean(m.ActiveAt(now)),
		"techniqueForbidden":   cedar.Boolean(forbiddenTech),
		"techniqueKnown":       cedar.Boolean(known),
		"techniqueMinLevel":    cedar.Long(info.MinLevel),
		"techniqueFragileSafe": cedar.Boolean(known && info.FragileSafe),
		"fragileTargets":       cedar.Long(fragile),
		"fragileAllowed":       cedar.Boolean(m.Rules.FragileAllowed),
		"rateBudget":           cedar.Long(m.Rules.MaxRequestsPerSecond),
		"requestedRate":        cedar.Long(requestedRate),
		"rateInvalid":          cedar.Boolean(rateInvalid),
		"contactSet":           cedar.Boolean(strings.TrimSpace(m.Rules.SOCContact) != ""),
		"deconflicted":         cedar.Boolean(deconflicted),
		"approvals":            cedar.Long(approvals),
		"clientApprovals":      cedar.Long(clientApprovals),
	})
	creq := func(action string) cedar.Request {
		return cedar.Request{
			Principal: cedar.NewEntityUID("User", cedar.String(req.RequestedBy)),
			Action:    cedar.NewEntityUID("Action", cedar.String(action)),
			Resource:  cedar.NewEntityUID("Mandate", cedar.String(m.ID)),
			Context:   cctx,
		}
	}

	if denied, reasons := e.pols.execute.forbidden(creq("execute")); denied {
		ev.decision.Reasons = reasons
		return ev
	}
	if denied, reasons := e.pols.release.forbidden(creq("release")); denied {
		ev.decision.Outcome = model.NeedsApproval
		ev.decision.Reasons = reasons
		return ev
	}
	ev.decision.Outcome = model.Allow
	ev.decision.Reasons = []string{"allow: every rule is satisfied"}
	return ev
}

func (e *Engine) candidate(req model.ActionRequest, m model.Mandate, ident, reason string, at time.Time) Candidate {
	return Candidate{OrgID: m.OrgID, MandateID: m.ID, RequestID: req.ID, Identifier: ident, Reason: reason, At: at}
}

func anyValidProof(proofs []model.OwnershipProof, assetID string, now time.Time) bool {
	for _, p := range proofs {
		if p.AssetID == assetID && p.ValidAt(now) {
			return true
		}
	}
	return false
}

// campaignID identifies an L3 campaign: an explicit parameter, else the request.
func campaignID(req model.ActionRequest) string {
	if c := req.Params["campaign"]; c != "" {
		return c
	}
	return req.ID
}

// countApprovals counts distinct approvers whose approval is bound to this
// request digest, not expired, not revoked and not given by the requester.
// The client-side count only includes approvers counted in the first one.
func countApprovals(list []model.Approval, req model.ActionRequest, now time.Time) (total, client int) {
	digest := req.Digest()
	seen := map[string]bool{} // approver -> client side
	for _, a := range list {
		who := strings.ToLower(strings.TrimSpace(a.Approver))
		if who == "" || a.RequestDigest != digest || a.Revoked ||
			strings.EqualFold(who, strings.TrimSpace(req.RequestedBy)) ||
			a.ApprovedAt.After(now) || !now.Before(a.ExpiresAt) {
			continue
		}
		seen[who] = seen[who] || a.ClientSide
	}
	for _, cs := range seen {
		total++
		if cs {
			client++
		}
	}
	return total, client
}
