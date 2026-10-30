package approval

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/SamGhosted/SENTINEL/ghost/internal/audit"
	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
	"github.com/SamGhosted/SENTINEL/ghost/internal/policy"
)

// Audit event kinds.
const (
	KindGranted  = "approval.granted"
	KindRefused  = "approval.refused"
	KindRevoked  = "approval.revoked"
	KindKill     = "killswitch.engaged"
	maxReasonLen = 1024
)

var (
	ErrInvalidRequest  = errors.New("approval: invalid request")
	ErrNoApprovalNeed  = errors.New("approval: this level takes no approval")
	ErrInvalidIdentity = errors.New("approval: invalid identity")
	ErrSelfApproval    = errors.New("approval: the requester cannot approve their own request")
	ErrNotApprover     = errors.New("approval: not a registered approver of this mandate")
	ErrUnknownMandate  = errors.New("approval: unknown mandate")
	ErrHalted          = errors.New("approval: mandate inactive or a kill switch is engaged")
	ErrBadSignature    = errors.New("approval: signature verification failed")
	ErrStarted         = errors.New("approval: the action has already started")
	ErrForbidden       = errors.New("approval: not allowed to engage this kill switch")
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
	// TTL optionally shortens the approval lifetime per level. It is capped
	// at the maximum age the decision point accepts.
	TTL map[model.Level]time.Duration
}

// Service is the approval service and kill switch. Mutations are serialised
// inside one process; Store.Add enforces uniqueness across processes.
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

// Lifetime is how long an approval for level l stays valid.
func (s *Service) lifetime(l model.Level) time.Duration {
	max := policy.MaxApprovalAgeL3L4
	if l >= model.L5 {
		max = policy.MaxApprovalAgeL5
	}
	if d, ok := s.cfg.TTL[l]; ok && d > 0 && d < max {
		return d
	}
	return max
}

// Status is the approval state of a request.
type Status struct {
	Digest                 [32]byte
	RequiredTotal          int
	RequiredClient         int
	Granted, GrantedClient int
	Refused, Satisfied     bool
	ApprovedBy             []string
}

// Approve records an approval of req by approver. sig is passed to the
// SignatureVerifier. The approval is bound to req.Digest().
func (s *Service) Approve(ctx context.Context, req model.ActionRequest, approver string, sig model.Signature) (model.Approval, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	requester, who, err := s.parties(req, approver)
	if err != nil {
		return model.Approval{}, err
	}
	if who == requester {
		return model.Approval{}, ErrSelfApproval
	}
	now := s.cfg.Clock.Now()
	m, err := s.loadMandate(ctx, req.MandateID)
	if err != nil {
		return model.Approval{}, err
	}
	if m.OrgID == "" || m.OrgID == policy.GlobalKillSwitch || !m.ActiveAt(now) {
		return model.Approval{}, ErrHalted
	}
	if halted, err := s.halted(ctx, m.OrgID); err != nil {
		return model.Approval{}, err
	} else if halted {
		return model.Approval{}, ErrHalted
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

	a := model.Approval{
		RequestDigest: digest, Approver: who, ClientSide: role == policy.ClientApprover,
		ApprovedAt: now, ExpiresAt: now.Add(s.lifetime(req.Level)), Signature: sig,
	}
	if err := s.cfg.Verifier.VerifyApproval(ctx, a, req); err != nil {
		return model.Approval{}, fmt.Errorf("%w: %v", ErrBadSignature, err)
	}
	if err := s.journal(ctx, who, KindGranted, req, map[string]string{
		"digest": hex.EncodeToString(digest[:]), "approver": who, "level": req.Level.String(),
		"client_side": strconv.FormatBool(a.ClientSide), "expires_at": a.ExpiresAt.UTC().Format(time.RFC3339),
		"sig_signer": sig.Signer, "sig_key_id": sig.KeyID,
	}); err != nil {
		return model.Approval{}, err
	}
	if err := s.cfg.Store.Add(ctx, a, now); err != nil {
		return model.Approval{}, err
	}
	return a, nil
}

// Refuse records that approver refuses req. The request is withdrawn: every
// approval given for it is revoked and no later one is accepted.
func (s *Service) Refuse(ctx context.Context, req model.ActionRequest, approver, reason string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	// The requester may withdraw their own request.
	_, who, err := s.parties(req, approver)
	if err != nil {
		return err
	}
	if len(reason) > maxReasonLen || !utf8.ValidString(reason) {
		return fmt.Errorf("%w: reason", ErrInvalidRequest)
	}
	m, err := s.loadMandate(ctx, req.MandateID)
	if err != nil {
		return err
	}
	role, err := s.cfg.Approvers.Role(ctx, m.ID, who)
	if err != nil {
		return fmt.Errorf("approval: approver directory: %w", err)
	}
	if role != policy.ProviderApprover && role != policy.ClientApprover {
		return ErrNotApprover
	}
	digest := req.Digest()
	if err := s.journal(ctx, who, KindRefused, req, map[string]string{
		"digest": hex.EncodeToString(digest[:]), "approver": who, "level": req.Level.String(), "reason": reason,
	}); err != nil {
		return err
	}
	return s.cfg.Store.Refuse(ctx, digest, who, s.cfg.Clock.Now())
}

// Revoke withdraws approver's approval of req, as long as the action has not
// started.
func (s *Service) Revoke(ctx context.Context, req model.ActionRequest, approver string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	_, who, err := s.parties(req, approver)
	if err != nil {
		return err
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
	return s.cfg.Store.Revoke(ctx, digest, who, now)
}

// Status reports how many live approvals req has against what its level
// requires. Client-side counts come from the approver directory.
func (s *Service) Status(ctx context.Context, req model.ActionRequest) (Status, error) {
	requester, _, err := s.parties(req, "x")
	if err != nil {
		return Status{}, err
	}
	m, err := s.loadMandate(ctx, req.MandateID)
	if err != nil {
		return Status{}, err
	}
	digest := req.Digest()
	st := Status{Digest: digest}
	st.RequiredTotal, st.RequiredClient, _ = Required(req.Level)
	if st.Refused, err = s.cfg.Store.Refused(ctx, digest); err != nil {
		return Status{}, fmt.Errorf("approval: store: %w", err)
	}
	list, err := s.cfg.Store.Approvals(ctx, digest)
	if err != nil {
		return Status{}, fmt.Errorf("approval: store: %w", err)
	}
	now := s.cfg.Clock.Now()
	seen := map[string]bool{}
	for _, a := range list {
		who, ok := policy.NormalizeSubject(a.Approver)
		if !ok || who == requester || seen[who] || !live(a, now) || a.RequestDigest != digest {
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
	st.Satisfied = !st.Refused && st.RequiredTotal > 0 &&
		st.Granted >= st.RequiredTotal && st.GrantedClient >= st.RequiredClient
	return st, nil
}

// EngageOrganisation stops every action of the organisation.
func (s *Service) EngageOrganisation(ctx context.Context, orgID, subject string) error {
	if orgID == "" || orgID == policy.GlobalKillSwitch || !utf8.ValidString(orgID) {
		return fmt.Errorf("%w: organisation", ErrInvalidRequest)
	}
	return s.engage(ctx, ScopeOrganisation, orgID, "", subject, func() error { return s.cfg.Kill.Engage(ctx, orgID) })
}

// EngageMandate stops every action of one mandate.
func (s *Service) EngageMandate(ctx context.Context, mandateID, subject string) error {
	m, err := s.loadMandate(ctx, mandateID)
	if err != nil {
		return err
	}
	return s.engage(ctx, ScopeMandate, m.ID, m.ID, subject, func() error { return s.cfg.Suspender.Suspend(ctx, m.ID) })
}

func (s *Service) engage(ctx context.Context, scope KillScope, id, mandateID, subject string, apply func() error) error {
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
	s.mu.Lock()
	defer s.mu.Unlock()
	ev := audit.Event{
		Time: s.cfg.Clock.Now().UTC(), Actor: who, Kind: KindKill, MandateID: mandateID,
		Data: map[string]string{"scope": string(scope), "id": id},
	}
	if _, err := s.cfg.Ledger.Append(ctx, ev); err != nil {
		return fmt.Errorf("approval: audit ledger: %w", err)
	}
	return apply()
}

// parties validates req and the approver identity, returning the normalized
// requester and approver.
func (s *Service) parties(req model.ActionRequest, approver string) (requester, who string, err error) {
	if _, _, needs := Required(req.Level); !needs {
		if req.Level.Valid() {
			return "", "", ErrNoApprovalNeed
		}
		return "", "", fmt.Errorf("%w: level", ErrInvalidRequest)
	}
	if req.ID == "" || req.MandateID == "" || !validUTF8(req) {
		return "", "", ErrInvalidRequest
	}
	var ok bool
	if requester, ok = policy.NormalizeSubject(req.RequestedBy); !ok {
		return "", "", fmt.Errorf("%w: requester", ErrInvalidRequest)
	}
	if who, ok = policy.NormalizeSubject(approver); !ok {
		return "", "", ErrInvalidIdentity
	}
	return requester, who, nil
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

// halted reports whether the global or the organisation kill switch is on.
func (s *Service) halted(ctx context.Context, orgID string) (bool, error) {
	for _, k := range []string{policy.GlobalKillSwitch, orgID} {
		on, err := s.cfg.Kill.Engaged(ctx, k)
		if err != nil {
			return false, fmt.Errorf("approval: kill switch state: %w", err)
		}
		if on {
			return true, nil
		}
	}
	return false, nil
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
