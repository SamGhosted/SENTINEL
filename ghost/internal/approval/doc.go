// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

// Package approval is GHOST's human-validation service and kill switch
// (docs/ghost/ARCHITECTURE.md §7). Humans approve or refuse an action request
// through it before execution, and it is the way to engage the kill switch
// of an organisation or of a mandate.
//
// # Approvals
//
// An approval is bound to model.ActionRequest.Digest(): the service computes
// the digest from the full request it is given and never from a caller
// supplied value, so changing any field of the request makes the approval
// void (the decision point looks approvals up by digest). Thresholds follow
// §4.1/§7 and what internal/policy enforces: L3 one approver, L4 two
// distinct approvers, L5 two distinct approvers including one client side.
// Required reports them. L1 and L2 never take approvals.
//
// Identities are canonicalised with policy.NormalizeSubject, the function the
// decision point uses, so one person cannot count twice by spelling their
// identity differently. The requester cannot approve their own request. The
// client side of an approver comes from policy.ApproverDirectory, never from
// the caller. An approval expires after the maximum age the decision point
// accepts (24 h for L3/L4, 4 h for L5), or sooner if configured.
// A refusal withdraws the request: it revokes every approval given for the
// digest and blocks any later one. Registered approvers and the requester
// (withdrawing their own request) may refuse. Revocation is refused once the
// action has started (ExecutionState).
//
// An approval is refused when the mandate is inactive or suspended, a kill
// switch is on, or the level exceeds the mandate's. The check is repeated
// after signature verification, which may take long, so a kill switch
// engaged meanwhile stops the approval. An L5 request must carry a rollback
// plan (Params[ParamRollback], §4.1). Present returns what the approver must
// see (§7: targets, technique, impact, rollback plan, risk level, digest).
// Status counts approvals the way the decision point does and reports
// whether the request is halted.
//
// # Kill switch
//
// EngageInstance, EngageOrganisation and EngageMandate stop everything: the
// decision point, the orchestrator and the egress controller read the global
// and organisation switches through policy.KillSwitch and the mandate switch
// through model.Mandate.Suspended (MandateSuspender). Who may engage
// is decided by KillAuthority (§7: any client-side signatory of the mandate).
// Lifting is a separate, privileged flow (ctl kill.lift, instance
// administrators only): Data.Release is journaled before it applies. Engaging never waits for the lock that
// serialises approvals (§7: the kill switch takes priority over everything),
// and organisation identifiers are taken verbatim: one with spaces or
// non-printable characters is refused rather than engaged on a key the
// decision point never reads.
//
// # Audit and failure
//
// Every approval, refusal, revocation and kill switch engagement is appended
// to the audit ledger before it takes effect; if the append fails, nothing
// happens (fail closed). The kill switch is the exception: it only stops
// actions, so with the ledger down it is applied all the same and
// ErrKillNotJournaled is returned. Refusing it would let executions already
// running go on (the decision point denies new requests, but an engine that
// started keeps its open connections) precisely when the instance is
// degraded. Once the event is journaled, the
// effect is applied even if the caller's context is cancelled. If the store
// fails after the append, the event is
// in the ledger without effect and the error is returned: the caller can
// retry. For approvals that is the safe direction (less is allowed than
// recorded); for revocations and kill switches the operation is idempotent
// and must be retried until it succeeds.
//
// # Identity and signatures
//
// The service does not authenticate anyone: callers pass the identity
// established by the authentication layer (OIDC, §16). Signing approvals with
// a hardware key (FIDO2/passkey, §7) is NOT done here. SignatureVerifier is
// the plug-in point: it receives the approval, its signature and the request,
// and must reject anything it cannot verify. Before calling it, the service
// refuses a signature naming a signer other than the approver, or carrying
// key material without a signer; the signature itself is journaled. Until a real verifier exists,
// AcceptUnsigned must be chosen explicitly and is for development only: with
// it, L4/L5 approvals are not strongly authenticated. No cryptography lives
// in this package.
package approval
