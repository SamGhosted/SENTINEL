// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package policy

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/SamGhosted/SENTINEL/ghost/internal/pqsig"
	"net/netip"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	cedar "github.com/cedar-policy/cedar-go"

	"github.com/SamGhosted/SENTINEL/ghost/internal/audit"
	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
)

const (
	// DefaultTokenTTL is the lifetime of an execution token unless configured.
	DefaultTokenTTL = 5 * time.Minute
	// MaxTokenTTL bounds the configurable lifetime: tokens stay short-lived.
	MaxTokenTTL = 15 * time.Minute
	// MaxApprovalAge bounds how long an approval stays usable after it was
	// given, whatever expiry it carries (§7: 24 h for L3, 4 h for L5; L4 is
	// not specified and gets the L3 value). Open question #1 in §19.
	MaxApprovalAgeL3L4 = 24 * time.Hour
	MaxApprovalAgeL5   = 4 * time.Hour

	maxTargets = 1024
	actor      = "ghost.pdp"
)

// Config injects everything the engine depends on. All fields except
// TokenTTL are required.
type Config struct {
	Mandates      MandateStore
	Assets        AssetStore
	Approvals     ApprovalStore
	Approvers     ApproverDirectory
	Operators     OperatorStore
	Techniques    TechniqueCatalog
	Deconfliction DeconflictionStore
	// Campaigns and Presence are optional but fail closed: without Campaigns
	// no L3 request is allowed (no campaign frame can be checked); without
	// Presence no fragile asset is ever lifted above L1.
	Campaigns  CampaignStore
	Presence   PresenceStore
	Candidates CandidateSink
	KillSwitch KillSwitch
	Issuances  IssuanceStore
	Resolver   Resolver
	Clock      Clock
	Ledger     audit.Ledger
	SigningKey ed25519.PrivateKey
	TokenTTL   time.Duration // default DefaultTokenTTL, at most MaxTokenTTL
	Durations  Durations     // administrator's expiry durations (D17); zero value = ceilings
	// UndeclaredRate caps the token of a request that does not declare its
	// rate (rate_rps): it no longer reserves the whole mandate budget
	// (roadmap C2). Zero means DefaultUndeclaredRate.
	UndeclaredRate int
}

// DefaultUndeclaredRate is the rate, per second, given to a request that
// declares none.
const DefaultUndeclaredRate = 1

// Engine is the single decision point. It holds no state of its own: token
// issuance state lives in the IssuanceStore.
type Engine struct {
	cfg   Config
	pols  *policySets
	keyID string
	// hybrid signs the execution tokens post-quantum (P9 A5); its
	// public key is what the egress controller verifies with.
	hybrid *pqsig.PrivateKey
}

var _ DecisionPoint = (*Engine)(nil)

func New(cfg Config) (*Engine, error) {
	switch {
	case cfg.Mandates == nil, cfg.Assets == nil, cfg.Approvals == nil, cfg.Approvers == nil,
		cfg.Operators == nil, cfg.Techniques == nil, cfg.Deconfliction == nil, cfg.Candidates == nil,
		cfg.KillSwitch == nil, cfg.Issuances == nil, cfg.Resolver == nil, cfg.Clock == nil, cfg.Ledger == nil:
		return nil, errors.New("policy: every store, the resolver, clock, kill switch and ledger are required")
	case len(cfg.SigningKey) != ed25519.PrivateKeySize:
		return nil, errors.New("policy: invalid Ed25519 signing key")
	case cfg.TokenTTL > MaxTokenTTL:
		return nil, fmt.Errorf("policy: token TTL above %v", MaxTokenTTL)
	}
	if err := cfg.Durations.Validate(); err != nil {
		return nil, err
	}
	if cfg.TokenTTL <= 0 {
		cfg.TokenTTL = DefaultTokenTTL
	}
	pols, err := loadPolicies()
	if err != nil {
		return nil, err
	}
	hk, err := TokenHybridKey(cfg.SigningKey)
	if err != nil {
		return nil, err
	}
	return &Engine{cfg: cfg, pols: pols, keyID: KeyID(hk.Public().Bytes()), hybrid: hk}, nil
}

// PolicyVersion is the hash of the embedded policy files.
func (e *Engine) PolicyVersion() string { return e.pols.version }

// KeyID identifies the token signing key.
func (e *Engine) KeyID() string { return e.keyID }

// TokenHybridKey derives the post-quantum token signing key from the
// engine's signing key.
func TokenHybridKey(priv ed25519.PrivateKey) (*pqsig.PrivateKey, error) {
	return pqsig.FromEd25519(priv, "ghost.policy.token.mldsa65.v1")
}

// TokenPublicKey is the key that verifies the engine's tokens (hybrid).
func TokenPublicKey(priv ed25519.PrivateKey) (ed25519.PublicKey, error) {
	hk, err := TokenHybridKey(priv)
	if err != nil {
		return nil, err
	}
	return ed25519.PublicKey(hk.Public().Bytes()), nil
}

// scopeAsset is an asset of the mandate, with what the token stage needs.
type scopeAsset struct {
	asset      model.Asset
	identifier string       // normalized
	prefix     netip.Prefix // valid when the identifier is an address or range
	proofUntil time.Time    // latest expiry of a valid proof; zero if none
	// proofUntilStrict is the same, under the tighter L3 freshness window
	// (L3ProofAge): the cutoff used for actions at L3 or above.
	proofUntilStrict time.Time
}

// evaluation is the outcome of one pass over the rules, before journaling.
type evaluation struct {
	decision   model.Decision
	mandate    model.Mandate
	requester  string        // normalized
	targets    []string      // normalized, same order as the request
	assets     []model.Asset // one per target, same order; set when in scope
	exclusions []string      // normalized
	scope      []scopeAsset
	info       TechniqueInfo
	proofUntil time.Time // earliest expiry among the proofs relied on
	rate       int       // requested rate, 0 when not given
	candidates []Candidate
	// fragileUncovered counts fragile assets hit above L1 that no open
	// maintenance window with the responsible present covers (§12.2).
	fragileUncovered int
	// frameUntil is the earliest end of the campaign dates or maintenance
	// windows the decision relied on; tokens never outlive it. Zero if none.
	frameUntil time.Time
	internal   string // infrastructure error detail, journaled but not in Reasons
}

// Decide evaluates req and journals the decision before returning it. If the
// ledger cannot record it, no authorization is returned (fail closed, §5).
func (e *Engine) Decide(ctx context.Context, req model.ActionRequest) (model.Decision, error) {
	ev := e.evaluate(ctx, req)

	data := e.auditData(req, ev.decision)
	if ev.internal != "" {
		data["error"] = truncate(ev.internal)
	}
	if len(ev.candidates) > 0 {
		ids := make([]string, 0, len(ev.candidates))
		for _, c := range ev.candidates {
			ids = append(ids, truncate(c.Identifier))
			if err := e.cfg.Candidates.Candidate(ctx, c); err != nil {
				data["candidate_error"] = truncate(err.Error())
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
	digest, _ := req.CheckedDigest() // zero for a request without one
	return model.Decision{
		RequestID: req.ID, RequestDigest: digest, Outcome: model.Deny,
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

// truncate bounds attacker-supplied strings in the ledger, cutting on a rune
// boundary.
func truncate(s string) string {
	if len(s) <= 256 {
		return s
	}
	n := 256
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n] + "…"
}

func truncateAll(in []string) []string {
	out := make([]string, len(in))
	for i, s := range in {
		out[i] = truncate(s)
	}
	return out
}

// checkRequest validates the shape of req and normalizes its targets.
// Duplicates after normalization ("a.org" and "A.ORG.") make the request
// malformed: one target, one spelling.
func checkRequest(req model.ActionRequest) (targets []string, requester string, ok bool) {
	if !req.Level.Valid() || req.ID == "" || req.Engine == "" || req.Technique == "" ||
		len(req.Targets) == 0 || len(req.Targets) > maxTargets {
		return nil, "", false
	}
	strs := []string{req.ID, req.MandateID, req.Engine, req.Technique, req.RequestedBy, req.Justification}
	strs = append(strs, req.Targets...)
	for k, v := range req.Params {
		strs = append(strs, k, v)
	}
	if !validUTF8Request(strs...) {
		return nil, "", false
	}
	requester, ok = normalizeSubject(req.RequestedBy)
	if !ok {
		return nil, "", false
	}
	seen := make(map[string]bool, len(req.Targets))
	targets = make([]string, len(req.Targets))
	for i, t := range req.Targets {
		n, err := NormalizeTarget(t)
		if err != nil || seen[n] {
			return nil, "", false
		}
		seen[n] = true
		targets[i] = n
	}
	return targets, requester, true
}

// checkMandate validates the mandate record and normalizes its exclusions.
// An exclusion that cannot be read makes the whole mandate unusable: a
// misread exclusion would silently put an excluded asset back in scope.
func checkMandate(m model.Mandate, id string) ([]string, bool) {
	if m.ID != id || m.OrgID == "" || m.OrgID == GlobalKillSwitch || !m.MaxLevel.Valid() ||
		!m.NotBefore.Before(m.NotAfter) {
		return nil, false
	}
	out := make([]string, 0, len(m.Exclusions))
	for _, x := range m.Exclusions {
		n, err := NormalizeTarget(x)
		if err != nil {
			return nil, false
		}
		out = append(out, n)
	}
	return out, true
}

func excludedBy(exclusions []string, rawExclusions []string, target string, assetID string) bool {
	for _, x := range exclusions {
		if covers(x, target) {
			return true
		}
	}
	for _, x := range rawExclusions {
		if x == assetID {
			return true
		}
	}
	return false
}

// parseRate reads the optional rate_rps parameter. Zero, negative or
// unparsable values make the request invalid for the rate rule.
func parseRate(params map[string]string) (rate int, invalid bool) {
	v, ok := params["rate_rps"]
	if !ok {
		return 0, false
	}
	n, err := strconv.ParseInt(v, 10, 32)
	if err != nil || n <= 0 {
		return 0, true
	}
	return int(n), false
}

// facts are the context attributes passed to the Cedar rules. Every field is
// always set (a missing attribute is an evaluation error, hence a refusal).
type facts struct {
	requestValid, mandateValid, killSwitch, suspended, operator bool
	excluded, outOfScope, noProof, fragile                      int
	level, maxLevel                                             int
	active, forbidden, known, fragileSafe, fragileAllowed       bool
	techniqueMinLevel                                           int
	rateBudget, requestedRate                                   int
	rateInvalid, contactSet, deconflicted, rollbackPlanSet      bool
	nonPreprod                                                  int
	activeValidation                                            bool
	campaignFramed, techniqueAnnounced, campaignWindowOpen      bool
	fragileUncovered                                            int
	approvals, clientApprovals                                  int
}

func (f facts) record() cedar.Record {
	return cedar.NewRecord(cedar.RecordMap{
		"requestValid":         cedar.Boolean(f.requestValid),
		"mandateValid":         cedar.Boolean(f.mandateValid),
		"killSwitchEngaged":    cedar.Boolean(f.killSwitch),
		"mandateSuspended":     cedar.Boolean(f.suspended),
		"operatorAuthorised":   cedar.Boolean(f.operator),
		"excludedTargets":      cedar.Long(f.excluded),
		"outOfScopeTargets":    cedar.Long(f.outOfScope),
		"targetsWithoutProof":  cedar.Long(f.noProof),
		"level":                cedar.Long(f.level),
		"mandateMaxLevel":      cedar.Long(f.maxLevel),
		"mandateActive":        cedar.Boolean(f.active),
		"techniqueForbidden":   cedar.Boolean(f.forbidden),
		"techniqueKnown":       cedar.Boolean(f.known),
		"techniqueMinLevel":    cedar.Long(f.techniqueMinLevel),
		"techniqueFragileSafe": cedar.Boolean(f.fragileSafe),
		"fragileTargets":       cedar.Long(f.fragile),
		"fragileAllowed":       cedar.Boolean(f.fragileAllowed),
		"rateBudget":           cedar.Long(f.rateBudget),
		"requestedRate":        cedar.Long(f.requestedRate),
		"rateInvalid":          cedar.Boolean(f.rateInvalid),
		"contactSet":           cedar.Boolean(f.contactSet),
		"deconflicted":         cedar.Boolean(f.deconflicted),
		"campaignFramed":       cedar.Boolean(f.campaignFramed),
		"techniqueAnnounced":   cedar.Boolean(f.techniqueAnnounced),
		"campaignWindowOpen":   cedar.Boolean(f.campaignWindowOpen),
		"fragileUncovered":     cedar.Long(f.fragileUncovered),
		"rollbackPlanSet":      cedar.Boolean(f.rollbackPlanSet),
		"nonPreprodTargets":    cedar.Long(f.nonPreprod),
		"activeValidation":     cedar.Boolean(f.activeValidation),
		"approvals":            cedar.Long(f.approvals),
		"clientApprovals":      cedar.Long(f.clientApprovals),
	})
}

// evaluate gathers facts (Go), then lets the Cedar rules decide. It has no
// side effects, so IssueToken can run it again.
//
// Facts are gathered in the §4.2 order and gathering stops after step 2 when
// the request is malformed, a kill switch is engaged, the mandate is
// suspended or invalid, or the requester is not an operator: such a request
// must not reach the asset, technique or approval stores, nor learn from the
// refusal reasons which identifiers are assets of the organisation, nor
// record candidates.
func (e *Engine) evaluate(ctx context.Context, req model.ActionRequest) (ev evaluation) {
	now := e.cfg.Clock.Now()
	// A request without a canonical digest (CreatedAt outside years
	// 0..9999) cannot be bound to anything: it is malformed, refused with a
	// zero digest, never a panic.
	digest, digestErr := req.CheckedDigest()
	ev.decision = model.Decision{
		RequestID: req.ID, RequestDigest: digest, Outcome: model.Deny,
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

	targets, requester, reqOK := checkRequest(req)
	reqOK = reqOK && digestErr == nil
	ev.targets, ev.requester = targets, requester

	m, err := e.cfg.Mandates.Mandate(ctx, req.MandateID)
	if errors.Is(err, ErrNotFound) {
		return fail("mandate_unknown: no such mandate", nil)
	} else if err != nil {
		return fail("store_error: mandate store unavailable", err)
	}
	ev.mandate = m
	exclusions, mandateOK := checkMandate(m, req.MandateID)
	ev.exclusions = exclusions

	killed, err := e.cfg.KillSwitch.Engaged(ctx, GlobalKillSwitch)
	if err != nil {
		return fail("store_error: kill switch state unavailable", err)
	}
	if !killed && m.OrgID != "" {
		if killed, err = e.cfg.KillSwitch.Engaged(ctx, m.OrgID); err != nil {
			return fail("store_error: kill switch state unavailable", err)
		}
	}
	isOp := false
	var portsErr error
	if reqOK && mandateOK {
		if isOp, err = e.cfg.Operators.IsOperator(ctx, m.ID, requester); err != nil {
			return fail("store_error: operator store unavailable", err)
		}
	}

	f := facts{
		requestValid: reqOK, mandateValid: mandateOK, killSwitch: killed, suspended: m.Suspended, operator: isOp,
		level: int(req.Level), maxLevel: int(m.MaxLevel), active: m.ActiveAt(now),
		fragileAllowed: m.Rules.FragileAllowed, rateBudget: m.Rules.MaxRequestsPerSecond,
		contactSet:      strings.TrimSpace(m.Rules.SOCContact) != "",
		rollbackPlanSet: strings.TrimSpace(req.Params[ParamRollbackPlan]) != "",
		// Neutral values for facts not gathered when the gate below is closed.
		known: true, fragileSafe: true, deconflicted: true,
		campaignFramed: true, techniqueAnnounced: true, campaignWindowOpen: true,
	}
	if reqOK && mandateOK && !killed && !m.Suspended && isOp {
		if msg, err := e.gather(ctx, req, &ev, &f, now); msg != "" {
			return fail(msg, err)
		}
		if f.known {
			_, _, portsErr = tokenPorts(req, ev.info)
		}
	}

	creq := func(action string) cedar.Request {
		return cedar.Request{
			Principal: cedar.NewEntityUID("User", cedar.String(requester)),
			Action:    cedar.NewEntityUID("Action", cedar.String(action)),
			Resource:  cedar.NewEntityUID("Mandate", cedar.String(m.ID)),
			Context:   f.record(),
		}
	}
	if denied, reasons := e.pols.execute.forbidden(creq("execute")); denied {
		ev.decision.Reasons = reasons
		return ev
	}
	// The token's ports and protocols are derived now, not only when the
	// token is issued: a request that could never get a token (tcp without
	// a port, invalid port or protocol) is refused at submission, before
	// anyone is asked to approve it (C10). Rule refusals above come first:
	// they say more about the request.
	if errors.Is(portsErr, errNoPort) {
		return fail("ports_missing: this technique has no default port; the request must set ports (for example 80,443)", nil)
	} else if portsErr != nil {
		return fail("ports_invalid: "+strings.TrimPrefix(portsErr.Error(), "policy: "), nil)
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

// gather collects the facts of §4.2 steps 3 to 9. A non-empty message means
// an infrastructure failure: the caller refuses.
func (e *Engine) gather(ctx context.Context, req model.ActionRequest, ev *evaluation, f *facts, now time.Time) (string, error) {
	m := ev.mandate

	// Mandate assets: scope, and IP ranges for fragility and token checks.
	inMandate := map[string]bool{}
	for _, id := range m.AssetIDs {
		a, err := e.cfg.Assets.Asset(ctx, id)
		if errors.Is(err, ErrNotFound) {
			continue
		} else if err != nil {
			return "store_error: asset store unavailable", err
		}
		n, err := NormalizeTarget(a.Identifier)
		if a.ID != id || a.OrgID != m.OrgID || err != nil {
			continue
		}
		inMandate[id] = true
		sa := scopeAsset{asset: a, identifier: n}
		if p, ok := targetPrefix(n); ok {
			sa.prefix = p
		}
		proofs, err := e.cfg.Assets.Proofs(ctx, a.ID)
		if err != nil {
			return "store_error: ownership proofs unavailable", err
		}
		sa.proofUntil = bestProof(proofs, a.ID, now, e.cfg.Durations.ProofAge())
		sa.proofUntilStrict = bestProof(proofs, a.ID, now, e.cfg.Durations.L3ProofAge())
		ev.scope = append(ev.scope, sa)
	}

	// Targets: scope, exclusions, fragility, ownership proofs.
	fragileHit := map[string]bool{}
	ev.assets = make([]model.Asset, len(ev.targets))
	for i, t := range ev.targets {
		a, err := e.cfg.Assets.AssetByIdentifier(ctx, m.OrgID, t)
		if errors.Is(err, ErrNotFound) {
			f.outOfScope++
			ev.candidates = append(ev.candidates, e.candidate(req, m, t, "unknown asset for this organisation", now))
			continue
		} else if err != nil {
			return "store_error: asset store unavailable", err
		}
		// Never trust the store's matching: the asset must carry exactly
		// this identifier (a store matching by suffix or prefix would put a
		// sub-domain or a wider range in scope).
		if n, err := NormalizeTarget(a.Identifier); err != nil || n != t {
			f.outOfScope++
			ev.candidates = append(ev.candidates, e.candidate(req, m, t, "unknown asset for this organisation", now))
			continue
		}
		if excludedBy(ev.exclusions, m.Exclusions, t, a.ID) {
			f.excluded++
			continue
		}
		if a.OrgID != m.OrgID || !inMandate[a.ID] {
			f.outOfScope++
			ev.candidates = append(ev.candidates, e.candidate(req, m, t, "asset not covered by the mandate", now))
			continue
		}
		ev.assets[i] = a
		if !a.Preproduction {
			f.nonPreprod++
		}
		if ids := fragileIDs(ev.scope, a, t); len(ids) > 0 {
			f.fragile++
			for _, id := range ids {
				fragileHit[id] = true
			}
		}
		if req.Level >= model.L2 {
			until := time.Time{}
			for _, s := range ev.scope {
				if s.asset.ID == a.ID {
					// L3 and above require a fresher proof (A3): an
					// intrusive action never relies on a proof older than
					// the L3 window, even if the general one is longer.
					if req.Level >= model.L3 {
						until = s.proofUntilStrict
					} else {
						until = s.proofUntil
					}
				}
			}
			if until.IsZero() {
				f.noProof++
			} else if ev.proofUntil.IsZero() || until.Before(ev.proofUntil) {
				ev.proofUntil = until
			}
		}
	}

	// Fragile assets above L1 need a maintenance window with the responsible
	// present (§12.2).
	if req.Level > model.L1 && len(fragileHit) > 0 {
		var err error
		if f.fragileUncovered, err = e.fragileCoverage(ctx, m, fragileHit, ev, now); err != nil {
			return "store_error: presence store unavailable", err
		}
	}

	// Technique declaration. A declaration without a valid level counts as
	// undeclared: an engine cannot escape the level check by declaring 0.
	info, err := e.cfg.Techniques.Technique(ctx, req.Engine, req.Technique)
	if errors.Is(err, ErrNotFound) {
		f.known = false
	} else if err != nil {
		return "store_error: technique catalogue unavailable", err
	} else if !info.MinLevel.Valid() {
		f.known = false
	}
	ev.info = info
	f.techniqueMinLevel = int(info.MinLevel)
	f.fragileSafe = f.known && info.FragileSafe
	f.activeValidation = f.known && info.ActiveValidation
	for _, x := range m.Rules.ForbiddenTechniques {
		if strings.EqualFold(strings.TrimSpace(x), strings.TrimSpace(req.Technique)) {
			f.forbidden = true
		}
	}

	ev.rate, f.rateInvalid = parseRate(req.Params)
	f.requestedRate = ev.rate

	// L3+: deconfliction and approvals.
	if req.Level >= model.L3 {
		kind := NotifySOC
		if m.Rules.BlindTest {
			kind = NotifyClientOfficer
		}
		if f.deconflicted, err = e.cfg.Deconfliction.Notified(ctx, m.ID, campaignID(req), kind); err != nil {
			return "store_error: deconfliction store unavailable", err
		}
		// The notification must be about this request: the announced
		// techniques and dates (§12.1), not a bare campaign flag.
		f.campaignFramed, f.techniqueAnnounced, f.campaignWindowOpen = false, false, false
		if e.cfg.Campaigns != nil {
			c, err := e.cfg.Campaigns.Announced(ctx, m.ID, campaignID(req), kind)
			switch {
			case errors.Is(err, ErrNotFound):
			case err != nil:
				return "store_error: campaign store unavailable", err
			case c.ID == campaignID(req) && c.MandateID == m.ID && c.ValidCampaign():
				f.campaignFramed = true
				f.campaignWindowOpen = !now.Before(c.NotBefore) && now.Before(c.NotAfter)
				f.techniqueAnnounced = c.Announces(req.Technique, c.NotBefore)
				if f.campaignWindowOpen {
					ev.limitFrame(c.NotAfter)
				}
			}
		}
		list, err := e.cfg.Approvals.Approvals(ctx, ev.decision.RequestDigest)
		if err != nil {
			return "store_error: approval store unavailable", err
		}
		if f.approvals, f.clientApprovals, err = e.countApprovals(ctx, list, req, ev, now); err != nil {
			return "store_error: approver directory unavailable", err
		}
	}
	return "", nil
}

func (e *Engine) candidate(req model.ActionRequest, m model.Mandate, ident, reason string, at time.Time) Candidate {
	return Candidate{OrgID: m.OrgID, MandateID: m.ID, RequestID: req.ID, Identifier: ident, Reason: reason, At: at}
}

// bestProof returns the latest effective expiry among the proofs of assetID
// valid at now, or zero if there is none. A proof's effective expiry is its
// own, cut at maxAge after its verification (D17: the administrator's proof
// duration, never above MaxProofTTL, holds whatever the stored proof says);
// a proof verified after now is not evidence yet.
func bestProof(proofs []model.OwnershipProof, assetID string, now time.Time, maxAge time.Duration) time.Time {
	var best time.Time
	for _, p := range proofs {
		if p.AssetID != assetID || !p.ValidAt(now) || p.VerifiedAt.After(now) {
			continue
		}
		until := p.ExpiresAt
		if limit := p.VerifiedAt.Add(maxAge); limit.Before(until) {
			until = limit
		}
		if now.Before(until) && until.After(best) {
			best = until
		}
	}
	return best
}

// limitFrame keeps the earliest end of the frames a decision relies on.
func (ev *evaluation) limitFrame(until time.Time) {
	if ev.frameUntil.IsZero() || until.Before(ev.frameUntil) {
		ev.frameUntil = until
	}
}

// fragileIDs returns the fragile assets of the mandate that target t (of
// asset a) touches: the asset itself, or fragile assets given by address
// whose range overlaps t.
func fragileIDs(scope []scopeAsset, a model.Asset, t string) []string {
	var ids []string
	if a.Fragile {
		ids = append(ids, a.ID)
	}
	if tp, ok := targetPrefix(t); ok {
		for _, s := range scope {
			if s.asset.Fragile && s.asset.ID != a.ID && s.prefix.IsValid() && s.prefix.Overlaps(tp) {
				ids = append(ids, s.asset.ID)
			}
		}
	}
	return ids
}

// fragileCoverage counts the fragile assets hit that are not covered by a
// maintenance window of the mandate that is open now and whose responsible
// person is recorded as present (§12.2). A window that is malformed, a
// missing presence store, or no presence record leaves the asset uncovered.
func (e *Engine) fragileCoverage(ctx context.Context, m model.Mandate, hit map[string]bool, ev *evaluation, now time.Time) (int, error) {
	uncovered := 0
	for id := range hit {
		covered := false
		for _, w := range m.Rules.FragileWindows {
			if !w.OpenAt(now) || !w.Covers(id) || e.cfg.Presence == nil {
				continue
			}
			ok, err := e.cfg.Presence.Present(ctx, m.ID, w.ID, w.Responsible, now)
			if err != nil {
				return 0, err
			}
			if ok {
				covered = true
				ev.limitFrame(w.NotAfter)
				break
			}
		}
		if !covered {
			uncovered++
		}
	}
	return uncovered, nil
}

// campaignID identifies an L3 campaign: an explicit parameter, else the request.
func campaignID(req model.ActionRequest) string {
	if c := req.Params["campaign"]; c != "" {
		return c
	}
	return req.ID
}

// countApprovals counts distinct approvers whose approval is bound to this
// request digest, given in the past and less than the maximum age ago, not
// expired, not revoked, not given by the requester, and who are registered
// approvers of the mandate. The client side comes from the directory, not
// from the approval record.
func (e *Engine) countApprovals(ctx context.Context, list []model.Approval, req model.ActionRequest, ev *evaluation, now time.Time) (total, client int, err error) {
	digest := ev.decision.RequestDigest
	roles := map[string]ApproverRole{}
	for _, a := range list {
		who, ok := normalizeSubject(a.Approver)
		if !ok || who == ev.requester || a.RequestDigest != digest || a.Revoked ||
			a.ApprovedAt.IsZero() || a.ApprovedAt.After(now) || !now.Before(a.ExpiresAt) ||
			now.Sub(a.ApprovedAt) >= e.cfg.Durations.ApprovalAge(req.Level) {
			continue
		}
		if _, done := roles[who]; done {
			continue
		}
		role, err := e.cfg.Approvers.Role(ctx, ev.mandate.ID, who)
		if err != nil {
			return 0, 0, err
		}
		if role == ProviderApprover || role == ClientApprover {
			roles[who] = role
		}
	}
	for _, r := range roles {
		total++
		if r == ClientApprover {
			client++
		}
	}
	return total, client, nil
}
