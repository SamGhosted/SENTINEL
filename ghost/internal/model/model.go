// Package model holds the data types shared by every GHOST core component.
// See docs/ghost/ARCHITECTURE.md §3.
package model

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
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
