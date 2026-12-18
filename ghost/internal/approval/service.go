// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package approval

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/SamGhosted/SENTINEL/ghost/internal/audit"
	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
	"github.com/SamGhosted/SENTINEL/ghost/internal/policy"
)

// Audit event kinds.
const (
	KindGranted = "approval.granted"
	KindRefused = "approval.refused"
	KindRevoked = "approval.revoked"
	KindKill    = "killswitch.engaged"
)

// Request parameters shown to approvers (§7). An L5 request must carry a
// rollback plan (§4.1); it is part of the digest like every parameter.
const (
	ParamRollback = policy.ParamRollbackPlan
	ParamImpact   = "impact"
)

const (
	maxReasonLen    = 1024
	maxIDLen        = 256  // organisation identifiers, key identifiers
	maxSignatureLen = 8192 // FIDO2 assertions with authenticator data fit easily
	maxJournalLen   = 256  // attacker-supplied request strings in the ledger
)

var (
	ErrInvalidRequest  = errors.New("approval: invalid request")
	ErrNoApprovalNeed  = errors.New("approval: this level takes no approval")
	ErrInvalidIdentity = errors.New("approval: invalid identity")
	ErrSelfApproval    = errors.New("approval: the requester cannot approve their own request")
	ErrNotApprover     = errors.New("approval: not a registered approver of this mandate")
	ErrUnknownMandate  = errors.New("approval: unknown mandate")
	ErrHalted          = errors.New("approval: mandate inactive or a kill switch is engaged")
	ErrOutOfMandate    = errors.New("approval: the request exceeds the mandate level")
	ErrBadSignature    = errors.New("approval: signature verification failed")
	ErrStarted         = errors.New("approval: the action has already started")
	ErrForbidden       = errors.New("approval: not allowed to engage this kill switch")
	// ErrKillNotJournaled: the kill switch is engaged, but its journal entry
	// could not be written. The stop is in force; the missing entry must be
	// investigated.
	ErrKillNotJournaled = errors.New("approval: kill switch engaged but not journaled")
)

// Config injects the service's dependencies. All fields except TTL are
// required.
type Config struct {
	Mandates  policy.MandateStore
	Approvers policy.ApproverDirectory
	Store     Store
	Kill      KillSwitchStore
	Suspender MandateSuspender
	Authority KillAuthority
	Execution ExecutionState
	Verifier  SignatureVerifier // use AcceptUnsigned explicitly for development
	Clock     policy.Clock
	Ledger    audit.Ledger
	// Durations are the administrator's expiry durations (D17); the zero
	// value means the ceilings. Use the same value as the decision point.
	// Validated by New (out of bounds is refused, not clamped).
	Durations policy.Durations
	// Emergency keeps a kill switch the ledger could not record (local
	// emergency journal, reconciled into the ledger later). Optional: nil
	// keeps the stop in force with no durable trace until the ledger works.
	Emergency EmergencyRecorder
}

// EmergencyRecorder keeps an event the ledger refused (package emergency).
type EmergencyRecorder interface {
	Record(ctx context.Context, ev audit.Event) error
}

// Service is the approval service and kill switch. Approval mutations are
// serialised inside one process; Store.Add enforces uniqueness across
// processes. Kill switch engagements never wait for that lock (§7: the kill
// switch takes priority over everything).
type Service struct {
	cfg Config
	mu  sync.Mutex
}

// New validates cfg and returns a Service.
func New(cfg Config) (*Service, error) {
	if cfg.Mandates == nil || cfg.Approvers == nil || cfg.Store == nil || cfg.Kill == nil ||
		cfg.Suspender == nil || cfg.Authority == nil || cfg.Execution == nil || cfg.Verifier == nil ||
		cfg.Clock == nil || cfg.Ledger == nil {
		return nil, errors.New("approval: every dependency is required")
	}
	if err := cfg.Durations.Validate(); err != nil {
		return nil, err
	}
	return &Service{cfg: cfg}, nil
}

// Required returns the approvals a level needs: total distinct approvers and,
// among them, client-side ones (§4.1, §7; mirrors internal/policy). ok is
// false for levels that take no approval.
func Required(l model.Level) (total, client int, ok bool) {
	switch l {
	case model.L3:
		return 1, 0, true
	case model.L4:
		return 2, 0, true
	case model.L5:
		return 2, 1, true
	}
	return 0, 0, false
}

// lifetime is how long an approval for level l stays valid; it is also the
// oldest age the decision point accepts.
func (s *Service) lifetime(l model.Level) time.Duration {
	return s.cfg.Durations.ApprovalAge(l)
}

// Status is the approval state of a request. Satisfied means the request has
// the approvals it needs and nothing currently halts it; the decision point
// still makes the final decision.
type Status struct {
	Digest                 [32]byte
	RequiredTotal          int
	RequiredClient         int
	Granted, GrantedClient int
	Refused, Satisfied     bool
	// Halted: the mandate is inactive or suspended, or a kill switch is on.
	Halted     bool
	ApprovedBy []string
}

// Approve records an approval of req by approver. sig is passed to the
// SignatureVerifier; if it names a signer, that signer must be the approver.
// The approval is bound to req.Digest().
func (s *Service) Approve(ctx context.Context, req model.ActionRequest, approver string, sig model.Signature) (model.Approval, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	requester, err := validRequest(req)
	if err != nil {
		return model.Approval{}, err
	}
	who, ok := policy.NormalizeSubject(approver)
	if !ok {
		return model.Approval{}, ErrInvalidIdentity
	}
	if who == requester {
		return model.Approval{}, ErrSelfApproval
	}
	if req.Level == model.L5 && strings.TrimSpace(req.Params[ParamRollback]) == "" {
		return model.Approval{}, fmt.Errorf("%w: an L5 request needs a rollback plan (%s)", ErrInvalidRequest, ParamRollback)
	}
	if err := checkSignature(sig, who); err != nil {
		return model.Approval{}, err
	}
	now := s.cfg.Clock.Now()
	m, err := s.loadMandate(ctx, req.MandateID)
	if err != nil {
		return model.Approval{}, err
	}
	if err := s.gate(ctx, m, now); err != nil {
		return model.Approval{}, err
	}
	if req.Level > m.MaxLevel {
		return model.Approval{}, ErrOutOfMandate
	}
	role, err := s.cfg.Approvers.Role(ctx, m.ID, who)
	if err != nil {
		return model.Approval{}, fmt.Errorf("approval: approver directory: %w", err)
	}
	if role != policy.ProviderApprover && role != policy.ClientApprover {
		return model.Approval{}, ErrNotApprover
	}
	digest := req.Digest()
	if refused, err := s.cfg.Store.Refused(ctx, digest); err != nil {
		return model.Approval{}, fmt.Errorf("approval: store: %w", err)
	} else if refused {
		return model.Approval{}, ErrRefused
	}
	list, err := s.cfg.Store.Approvals(ctx, digest)
	if err != nil {
		return model.Approval{}, fmt.Errorf("approval: store: %w", err)
	}
	for _, a := range list {
		if live(a, now) && sameIdentity(a.Approver, who) {
			return model.Approval{}, ErrDuplicate
		}
	}

	sig.Signature = append([]byte(nil), sig.Signature...)
	a := model.Approval{
		RequestDigest: digest, Approver: who, ClientSide: role == policy.ClientApprover,
		ApprovedAt: now, ExpiresAt: now.Add(s.lifetime(req.Level)), Signature: sig,
	}
	if err := s.cfg.Verifier.VerifyApproval(ctx, a, req); err != nil {
		return model.Approval{}, fmt.Errorf("%w: %v", ErrBadSignature, err)
	}
	// Verification may take long (hardware key, network): a kill switch
	// engaged meanwhile must stop this approval.
	if m, err = s.loadMandate(ctx, req.MandateID); err != nil {
		return model.Approval{}, err
	}
	if err := s.gate(ctx, m, now); err != nil {
		return model.Approval{}, err
	}
	targets, _ := json.Marshal(truncateAll(req.Targets))
	data := map[string]string{
		"digest": hex.EncodeToString(digest[:]), "approver": who, "level": req.Level.String(),
		"client_side": strconv.FormatBool(a.ClientSide), "expires_at": a.ExpiresAt.UTC().Format(time.RFC3339),
		"engine": truncate(req.Engine), "technique": truncate(req.Technique), "targets": string(targets),
		"requested_by": requester,
		"sig_signer":   sig.Signer, "sig_key_id": sig.KeyID, "sig": hex.EncodeToString(sig.Signature),
	}
	if !sig.SignedAt.IsZero() {
		data["sig_signed_at"] = sig.SignedAt.UTC().Format(time.RFC3339Nano)
	}
	if err := s.journal(ctx, who, KindGranted, req, data); err != nil {
		return model.Approval{}, err
	}
	// Journaled: the effect must not depend on the caller still waiting.
	if err := s.cfg.Store.Add(context.WithoutCancel(ctx), a, now); err != nil {
		return model.Approval{}, err
	}
	return a, nil
}

// Refuse records that approver refuses req. The request is withdrawn: every
// approval given for it is revoked and no later one is accepted. Registered
// approvers of the mandate and the requester (withdrawing their own request)
// may refuse.
func (s *Service) Refuse(ctx context.Context, req model.ActionRequest, approver, reason string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	requester, err := validRequest(req)
	if err != nil {
		return err
	}
	who, ok := policy.NormalizeSubject(approver)
	if !ok {
		return ErrInvalidIdentity
	}
	if len(reason) > maxReasonLen || !utf8.ValidString(reason) {
		return fmt.Errorf("%w: reason", ErrInvalidRequest)
	}
	m, err := s.loadMandate(ctx, req.MandateID)
	if err != nil {
		return err
	}
	if who != requester {
		role, err := s.cfg.Approvers.Role(ctx, m.ID, who)
		if err != nil {
			return fmt.Errorf("approval: approver directory: %w", err)
		}
		if role != policy.ProviderApprover && role != policy.ClientApprover {
			return ErrNotApprover
		}
	}
	digest := req.Digest()
	if err := s.journal(ctx, who, KindRefused, req, map[string]string{
		"digest": hex.EncodeToString(digest[:]), "approver": who, "level": req.Level.String(), "reason": reason,
		"withdrawn_by_requester": strconv.FormatBool(who == requester),
	}); err != nil {
		return err
	}
	return s.cfg.Store.Refuse(context.WithoutCancel(ctx), digest, who, s.cfg.Clock.Now())
}

// Revoke withdraws approver's approval of req, as long as the action has not
// started.
func (s *Service) Revoke(ctx context.Context, req model.ActionRequest, approver string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if _, err := validRequest(req); err != nil {
		return err
	}
	who, ok := policy.NormalizeSubject(approver)
	if !ok {
		return ErrInvalidIdentity
	}
	digest := req.Digest()
	started, err := s.cfg.Execution.Started(ctx, digest)
	if err != nil {
		return fmt.Errorf("approval: execution state: %w", err)
	}
	if started {
		return ErrStarted
	}
	now := s.cfg.Clock.Now()
	list, err := s.cfg.Store.Approvals(ctx, digest)
	if err != nil {
		return fmt.Errorf("approval: store: %w", err)
	}
	found := false
	for _, a := range list {
		found = found || (live(a, now) && sameIdentity(a.Approver, who))
	}
	if !found {
		return ErrNoApproval
	}
	if err := s.journal(ctx, who, KindRevoked, req, map[string]string{
		"digest": hex.EncodeToString(digest[:]), "approver": who, "level": req.Level.String(),
	}); err != nil {
		return err
	}
	return s.cfg.Store.Revoke(context.WithoutCancel(ctx), digest, who, now)
}

// Status reports how many live approvals req has against what its level
// requires, counted the way the decision point counts them. Client-side
// counts come from the approver directory.
func (s *Service) Status(ctx context.Context, req model.ActionRequest) (Status, error) {
	requester, err := validRequest(req)
	if err != nil {
		return Status{}, err
	}
	m, err := s.loadMandate(ctx, req.MandateID)
	if err != nil {
		return Status{}, err
	}
	now := s.cfg.Clock.Now()
	digest := req.Digest()
	st := Status{Digest: digest}
	st.RequiredTotal, st.RequiredClient, _ = Required(req.Level)
	switch err := s.gate(ctx, m, now); {
	case errors.Is(err, ErrHalted):
		st.Halted = true
	case err != nil:
		return Status{}, err
	}
	if st.Refused, err = s.cfg.Store.Refused(ctx, digest); err != nil {
		return Status{}, fmt.Errorf("approval: store: %w", err)
	}
	list, err := s.cfg.Store.Approvals(ctx, digest)
	if err != nil {
		return Status{}, fmt.Errorf("approval: store: %w", err)
	}
	seen := map[string]bool{}
	for _, a := range list {
		who, ok := policy.NormalizeSubject(a.Approver)
		if !ok || who == requester || seen[who] || !live(a, now) || a.RequestDigest != digest ||
			now.Sub(a.ApprovedAt) >= s.lifetime(req.Level) {
			continue
		}
		role, err := s.cfg.Approvers.Role(ctx, m.ID, who)
		if err != nil {
			return Status{}, fmt.Errorf("approval: approver directory: %w", err)
		}
		if role != policy.ProviderApprover && role != policy.ClientApprover {
			continue
		}
		seen[who] = true
		st.ApprovedBy = append(st.ApprovedBy, who)
		st.Granted++
		if role == policy.ClientApprover {
			st.GrantedClient++
		}
	}
	st.Satisfied = !st.Refused && !st.Halted && req.Level <= m.MaxLevel && st.RequiredTotal > 0 &&
		st.Granted >= st.RequiredTotal && st.GrantedClient >= st.RequiredClient
	return st, nil
}

// Presentation is what an approver is shown before deciding (§7): the
// targets, the technique, the expected impact, the rollback plan (L5) and the
// risk level, with the digest the approval will be bound to. Its slices and
// map are copies.
type Presentation struct {
	Digest         [32]byte
	RequestID      string
	MandateID      string
	OrgID          string
	Engine         string
	Technique      string
	Targets        []string
	Level          model.Level
	Risk           string
	Impact         string // Params[ParamImpact]
	Rollback       string // Params[ParamRollback]
	Justification  string
	RequestedBy    string // normalized
	Params         map[string]string
	RequiredTotal  int
	RequiredClient int
}

// risk describes each level for approvers (§4.1).
var risk = map[model.Level]string{
	// French, neutral wording (lab correction C34): shown to approvers.
	model.L3: "L3 évaluation de sécurité autorisée : contrôles actifs des faiblesses, dans le cadre des règles d'engagement",
	model.L4: "L4 investigation approfondie : analyse, recherche de menaces et collecte de preuves sur les systèmes de l'organisation",
	model.L5: "L5 correction approuvée : changement de configuration, correctif, révocation ou blocage sur les systèmes de l'organisation",
}

// Present returns what an approver must see before approving req.
func (s *Service) Present(ctx context.Context, req model.ActionRequest) (Presentation, error) {
	requester, err := validRequest(req)
	if err != nil {
		return Presentation{}, err
	}
	m, err := s.loadMandate(ctx, req.MandateID)
	if err != nil {
		return Presentation{}, err
	}
	p := Presentation{
		Digest: req.Digest(), RequestID: req.ID, MandateID: m.ID, OrgID: m.OrgID, Engine: req.Engine,
		Technique: req.Technique, Targets: append([]string(nil), req.Targets...), Level: req.Level,
		Risk: risk[req.Level], Impact: req.Params[ParamImpact], Rollback: req.Params[ParamRollback],
		Justification: req.Justification, RequestedBy: requester, Params: make(map[string]string, len(req.Params)),
	}
	for k, v := range req.Params {
		p.Params[k] = v
	}
	p.RequiredTotal, p.RequiredClient, _ = Required(req.Level)
	return p, nil
}

// EngageOrganisation stops every action of the organisation. orgID must be
// the exact identifier the decision point reads (no normalization: a
// different spelling would engage a key nobody checks).
func (s *Service) EngageOrganisation(ctx context.Context, orgID, subject string) error {
	if !validID(orgID) || orgID == policy.GlobalKillSwitch {
		return fmt.Errorf("%w: organisation", ErrInvalidRequest)
	}
	return s.engage(ctx, ScopeOrganisation, orgID, "", subject, func(ctx context.Context) error {
		return s.cfg.Kill.Engage(ctx, orgID)
	})
}

// EngageInstance engages the global kill switch: every action of every
// organisation of the instance stops (§4.2 step 1).
func (s *Service) EngageInstance(ctx context.Context, subject string) error {
	return s.engage(ctx, ScopeInstance, policy.GlobalKillSwitch, "", subject, func(ctx context.Context) error {
		return s.cfg.Kill.Engage(ctx, policy.GlobalKillSwitch)
	})
}

// EngageMandate stops every action of one mandate.
func (s *Service) EngageMandate(ctx context.Context, mandateID, subject string) error {
	m, err := s.loadMandate(ctx, mandateID)
	if err != nil {
		return err
	}
	return s.engage(ctx, ScopeMandate, m.ID, m.ID, subject, func(ctx context.Context) error {
		return s.cfg.Suspender.Suspend(ctx, m.ID)
	})
}

// engage does not take s.mu: it must never wait behind an approval. The
// stores are atomic and engaging is idempotent.
//
// The kill switch is journaled before it is applied, like every effect. But
// it only ever stops actions, and it takes priority over everything (§7):
// when the ledger cannot record it, it is applied all the same and
// ErrKillNotJournaled is returned. Refusing it would leave running actions
// going precisely when the instance is degraded (the egress controller cuts
// first and journals after, for the same reason).
func (s *Service) engage(ctx context.Context, scope KillScope, id, mandateID, subject string, apply func(context.Context) error) error {
	who, ok := policy.NormalizeSubject(subject)
	if !ok {
		return ErrInvalidIdentity
	}
	allowed, err := s.cfg.Authority.MayEngage(ctx, scope, id, who)
	if err != nil {
		return fmt.Errorf("approval: kill authority: %w", err)
	}
	if !allowed {
		return ErrForbidden
	}
	ev := audit.Event{
		Time: s.cfg.Clock.Now().UTC(), Actor: who, Kind: KindKill, MandateID: mandateID,
		Data: map[string]string{"scope": string(scope), "id": id},
	}
	if _, err := s.cfg.Ledger.Append(ctx, ev); err != nil {
		applied := apply(context.WithoutCancel(ctx))
		kept := "not kept: no emergency journal"
		if s.cfg.Emergency != nil {
			if eerr := s.cfg.Emergency.Record(context.WithoutCancel(ctx), ev); eerr != nil {
				kept = "not kept: emergency journal: " + eerr.Error()
			} else {
				kept = "kept in the emergency journal, reconciled when the ledger works again"
			}
		}
		return errors.Join(fmt.Errorf("%w (%s): %v", ErrKillNotJournaled, kept, err), applied)
	}
	return apply(context.WithoutCancel(ctx))
}

// validRequest checks req and returns its normalized requester.
func validRequest(req model.ActionRequest) (requester string, err error) {
	if _, _, needs := Required(req.Level); !needs {
		if req.Level.Valid() {
			return "", ErrNoApprovalNeed
		}
		return "", fmt.Errorf("%w: level", ErrInvalidRequest)
	}
	if req.ID == "" || req.MandateID == "" || !validUTF8(req) {
		return "", ErrInvalidRequest
	}
	// Every later Digest call relies on this check.
	if _, err := req.CheckedDigest(); err != nil {
		return "", fmt.Errorf("%w: no canonical digest: %v", ErrInvalidRequest, err)
	}
	requester, ok := policy.NormalizeSubject(req.RequestedBy)
	if !ok {
		return "", fmt.Errorf("%w: requester", ErrInvalidRequest)
	}
	return requester, nil
}

// checkSignature refuses a signature that names someone other than the
// approver, or one that carries key material without naming its signer.
// Whether the signature is genuine is the SignatureVerifier's job.
func checkSignature(sig model.Signature, who string) error {
	if len(sig.Signature) > maxSignatureLen || len(sig.KeyID) > maxIDLen || !utf8.ValidString(sig.KeyID) {
		return fmt.Errorf("%w: malformed signature", ErrBadSignature)
	}
	if sig.Signer == "" {
		if len(sig.Signature) > 0 || sig.KeyID != "" || !sig.SignedAt.IsZero() {
			return fmt.Errorf("%w: signature without signer", ErrBadSignature)
		}
		return nil
	}
	if signer, ok := policy.NormalizeSubject(sig.Signer); !ok || signer != who {
		return fmt.Errorf("%w: signer is not the approver", ErrBadSignature)
	}
	return nil
}

func (s *Service) loadMandate(ctx context.Context, id string) (model.Mandate, error) {
	m, err := s.cfg.Mandates.Mandate(ctx, id)
	if errors.Is(err, policy.ErrNotFound) {
		return model.Mandate{}, ErrUnknownMandate
	} else if err != nil {
		return model.Mandate{}, fmt.Errorf("approval: mandate store: %w", err)
	}
	if m.ID != id {
		return model.Mandate{}, ErrUnknownMandate
	}
	return m, nil
}

// gate returns ErrHalted if m is not active at now (window, suspension) or
// if the global or organisation kill switch is on.
func (s *Service) gate(ctx context.Context, m model.Mandate, now time.Time) error {
	if m.OrgID == "" || m.OrgID == policy.GlobalKillSwitch || !m.ActiveAt(now) {
		return ErrHalted
	}
	for _, k := range []string{policy.GlobalKillSwitch, m.OrgID} {
		on, err := s.cfg.Kill.Engaged(ctx, k)
		if err != nil {
			return fmt.Errorf("approval: kill switch state: %w", err)
		}
		if on {
			return ErrHalted
		}
	}
	return nil
}

// journal appends the event; the caller applies the effect only on success.
func (s *Service) journal(ctx context.Context, actor, kind string, req model.ActionRequest, data map[string]string) error {
	_, err := s.cfg.Ledger.Append(ctx, audit.Event{
		Time: s.cfg.Clock.Now().UTC(), Actor: actor, Kind: kind,
		MandateID: req.MandateID, RequestID: req.ID, Data: data,
	})
	if err != nil {
		return fmt.Errorf("approval: audit ledger: %w", err)
	}
	return nil
}

// live reports whether a is neither revoked nor expired nor from the future.
func live(a model.Approval, now time.Time) bool {
	return !a.Revoked && !a.ApprovedAt.IsZero() && !a.ApprovedAt.After(now) && now.Before(a.ExpiresAt)
}

func sameIdentity(stored, normalized string) bool {
	n, ok := policy.NormalizeSubject(stored)
	return ok && n == normalized
}

// validID accepts identifiers made of printable ASCII without spaces, so
// that no invisible or surrounding character can make two spellings of one
// identifier.
func validID(s string) bool {
	if s == "" || len(s) > maxIDLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x21 || s[i] > 0x7e {
			return false
		}
	}
	return true
}

// truncate bounds request strings in the ledger, cutting on a rune boundary.
func truncate(s string) string {
	if len(s) <= maxJournalLen {
		return s
	}
	i := maxJournalLen
	for i > 0 && !utf8.RuneStart(s[i]) {
		i--
	}
	return s[:i] + "…"
}

func truncateAll(ss []string) []string {
	out := make([]string, 0, len(ss))
	for _, s := range ss {
		out = append(out, truncate(s))
	}
	return out
}

// validUTF8 mirrors the decision point's check: encoding/json replaces
// invalid bytes, so two requests differing only in them would share a digest.
func validUTF8(r model.ActionRequest) bool {
	ss := []string{r.ID, r.MandateID, r.Engine, r.Technique, r.RequestedBy, r.Justification}
	ss = append(ss, r.Targets...)
	for k, v := range r.Params {
		ss = append(ss, k, v)
	}
	for _, s := range ss {
		if !utf8.ValidString(s) {
			return false
		}
	}
	return true
}
