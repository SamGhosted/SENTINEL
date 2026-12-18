// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

// Package model holds the data types shared by every GHOST core component.
// See docs/ghost/ARCHITECTURE.md §3.
package model

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// Level is a GHOST authorization level (architecture §4.1).
type Level int

const (
	L1 Level = iota + 1 // passive analysis
	L2                  // non-intrusive discovery
	L3                  // controlled pentest
	L4                  // deep investigation
	L5                  // approved remediation
)

func (l Level) String() string {
	if l < L1 || l > L5 {
		return fmt.Sprintf("Level(%d)", int(l))
	}
	return fmt.Sprintf("L%d", int(l))
}

// Valid reports whether l is one of L1..L5.
func (l Level) Valid() bool { return l >= L1 && l <= L5 }

type AssetKind string

const (
	AssetDomain     AssetKind = "domain"
	AssetWebsite    AssetKind = "website"
	AssetIPRange    AssetKind = "ip_range"
	AssetHost       AssetKind = "host"
	AssetCloud      AssetKind = "cloud_account"
	AssetRepository AssetKind = "repository"
)

type Organisation struct {
	ID        string
	LegalName string
}

type Asset struct {
	ID         string
	OrgID      string
	Kind       AssetKind
	Identifier string // canonical form: lower-case domain, CIDR, URL…
	// Fragile assets (OT/ICS, medical, legacy) are limited to L1 unless the
	// mandate explicitly lifts it (architecture §12.2).
	Fragile bool
	// Preproduction marks an asset that holds no real data: only such an
	// asset may reach L5 active validation (decision D57). A production
	// asset is refused at L5 even when the mandate would allow it.
	Preproduction bool
}

type ProofMethod string

const (
	ProofDNSTXT    ProofMethod = "dns_txt"
	ProofWellKnown ProofMethod = "well_known_file"
	ProofAttested  ProofMethod = "signed_attestation"
)

type OwnershipProof struct {
	AssetID       string
	Method        ProofMethod
	ExpectedValue string
	VerifiedAt    time.Time
	ExpiresAt     time.Time
	Valid         bool
}

// ValidAt reports whether the proof was verified and has not expired at t.
func (p OwnershipProof) ValidAt(t time.Time) bool {
	return p.Valid && !p.VerifiedAt.IsZero() && t.Before(p.ExpiresAt)
}

// RulesOfEngagement bounds what a mandate allows (architecture §3.1, §12).
type RulesOfEngagement struct {
	MaxRequestsPerSecond int
	ForbiddenTechniques  []string
	SOCContact           string
	BlindTest            bool // SOC not warned; a client officer is (§12.1)
	FragileAllowed       bool // lifts the L1 cap on fragile assets (§12.2)
	// FragileWindows are the maintenance windows during which the L1 cap of
	// the listed fragile assets may be lifted (§12.2). FragileAllowed alone
	// is not enough: without a window covering the asset, with its
	// responsible person present, the cap stays. Empty on older mandates,
	// which keeps their fragile assets at L1.
	FragileWindows []MaintenanceWindow
}

// MaintenanceWindow is a period agreed with the client during which fragile
// assets may be tested above L1, provided the person responsible for the
// system is present (architecture §12.2).
type MaintenanceWindow struct {
	ID          string
	AssetIDs    []string // fragile assets the window covers; empty covers none
	NotBefore   time.Time
	NotAfter    time.Time
	Responsible string // subject who must be present at the client's side
}

// ValidWindow reports whether the window is well formed.
func (w MaintenanceWindow) ValidWindow() bool {
	return w.ID != "" && w.Responsible != "" && len(w.AssetIDs) > 0 && w.NotBefore.Before(w.NotAfter)
}

// OpenAt reports whether t lies inside the window.
func (w MaintenanceWindow) OpenAt(t time.Time) bool {
	return w.ValidWindow() && !t.Before(w.NotBefore) && t.Before(w.NotAfter)
}

// Covers reports whether the window lists the asset.
func (w MaintenanceWindow) Covers(assetID string) bool {
	for _, id := range w.AssetIDs {
		if id == assetID {
			return true
		}
	}
	return false
}

// Campaign is what was announced to the client's security centre before an
// L3 campaign: the techniques and the dates (architecture §12.1). A
// notification is about this frame, not about a bare campaign identifier.
type Campaign struct {
	ID         string
	MandateID  string
	Techniques []string
	NotBefore  time.Time
	NotAfter   time.Time
}

// ValidCampaign reports whether the announcement is well formed.
func (c Campaign) ValidCampaign() bool {
	if c.ID == "" || c.MandateID == "" || len(c.Techniques) == 0 || !c.NotBefore.Before(c.NotAfter) {
		return false
	}
	for _, t := range c.Techniques {
		if strings.TrimSpace(t) == "" {
			return false
		}
	}
	return true
}

// Announces reports whether technique was announced and t lies inside the
// announced dates. Technique names compare case-insensitively, like the
// forbidden list of the rules of engagement.
func (c Campaign) Announces(technique string, t time.Time) bool {
	if !c.ValidCampaign() || t.Before(c.NotBefore) || !t.Before(c.NotAfter) {
		return false
	}
	for _, x := range c.Techniques {
		if strings.EqualFold(strings.TrimSpace(x), strings.TrimSpace(technique)) {
			return true
		}
	}
	return false
}

// DisclosureStage is a step of the coordinated disclosure of a weakness found
// in third-party software (architecture §12.3).
type DisclosureStage string

const (
	DisclosureClientInformed DisclosureStage = "client_informed"
	DisclosureClientConsent  DisclosureStage = "client_consent"
	DisclosureClientDeclined DisclosureStage = "client_declined" // terminal: nothing leaves GHOST
	DisclosureReported       DisclosureStage = "reported_to_vendor"
	DisclosureAcknowledged   DisclosureStage = "vendor_acknowledged"
	DisclosureFixPublished   DisclosureStage = "fix_published"
)

// DefaultDisclosureDelay is the standard delay between the report to the
// vendor and the end of the coordinated period (architecture §12.3).
const DefaultDisclosureDelay = 90 * 24 * time.Hour

// Disclosure is the state of one coordinated disclosure. Every transition is
// an event of the audit ledger.
type Disclosure struct {
	ID         string
	MandateID  string
	FindingID  string
	Vendor     string // vendor, its security channel or the national CERT
	Stage      DisclosureStage
	ReportedAt time.Time // zero until reported
	Deadline   time.Time // ReportedAt + delay; zero until reported
}

type Signature struct {
	Signer    string
	KeyID     string
	SignedAt  time.Time
	Signature []byte
}

type Mandate struct {
	ID          string
	OrgID       string
	AssetIDs    []string
	Exclusions  []string // asset identifiers explicitly out of scope
	MaxLevel    Level
	NotBefore   time.Time
	NotAfter    time.Time
	Rules       RulesOfEngagement
	Signatories []Signature
	Version     int
	Suspended   bool // kill switch for this mandate
}

// ActiveAt reports whether the mandate's time window contains t and it is not suspended.
func (m Mandate) ActiveAt(t time.Time) bool {
	return !m.Suspended && !t.Before(m.NotBefore) && t.Before(m.NotAfter)
}

// ActionRequest is what an engine proposes; nothing runs until the decision
// point authorizes it (architecture §5).
type ActionRequest struct {
	ID            string
	MandateID     string
	Engine        string
	Technique     string
	RequestedBy   string
	Targets       []string // asset identifiers as given by the engine
	Params        map[string]string
	Level         Level
	Justification string
	CreatedAt     time.Time
}

// Digest is the canonical hash of the request. Approvals are bound to it, so
// changing any field invalidates them (architecture §7).
func (r ActionRequest) Digest() [32]byte {
	d, err := r.CheckedDigest()
	if err != nil {
		panic("model: ActionRequest is always marshalable: " + err.Error())
	}
	return d
}

// CheckedDigest is Digest without the panic: it fails when the request has
// no canonical encoding, which happens when CreatedAt lies outside years
// 0..9999 (encoding/json refuses such times). Components that receive
// requests from engines or callers use it before anything else, so that a
// malformed request is refused and journaled instead of crashing the process.
func (r ActionRequest) CheckedDigest() ([32]byte, error) {
	// encoding/json emits struct fields in declaration order and sorts map
	// keys, which makes the encoding canonical for this type.
	b, err := json.Marshal(r)
	if err != nil {
		return [32]byte{}, err
	}
	return sha256.Sum256(b), nil
}

type Outcome string

const (
	Allow         Outcome = "allow"
	Deny          Outcome = "deny"
	NeedsApproval Outcome = "needs_approval"
)

type Decision struct {
	RequestID     string
	RequestDigest [32]byte
	Outcome       Outcome
	Reasons       []string
	PolicyVersion string
	DecidedAt     time.Time
}

type Approval struct {
	RequestDigest [32]byte
	Approver      string
	ClientSide    bool // L5 needs at least one approver from the client (§4.1)
	ApprovedAt    time.Time
	ExpiresAt     time.Time
	Revoked       bool
	Signature     Signature
}

// ExecutionToken is the short-lived, signed permission the egress controller
// enforces (architecture §4.2, §4.3).
type ExecutionToken struct {
	RequestID     string
	RequestDigest [32]byte
	MandateID     string   // lets the egress controller apply the mandate kill switch
	Addresses     []string // resolved by the decision point, never by the engine
	Ports         []int
	Protocols     []string // "tcp", "udp", "icmp"
	MaxRate       int
	IssuedAt      time.Time
	ExpiresAt     time.Time
	KeyID         string
	Signature     []byte
}
