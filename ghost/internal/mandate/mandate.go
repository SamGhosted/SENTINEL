// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package mandate

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/SamGhosted/SENTINEL/ghost/internal/pqsig"
	"slices"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
)

// canonicalPrefix is a domain-separation tag; bump it if the encoding changes.
const canonicalPrefix = "ghost-mandate-v1\n"

var (
	ErrInvalidLevel      = errors.New("mandate: invalid maximum level")
	ErrInvalidWindow     = errors.New("mandate: invalid time window")
	ErrExpired           = errors.New("mandate: expired")
	ErrMissingField      = errors.New("mandate: missing required field")
	ErrSOCContactMissing = errors.New("mandate: SOC contact required from L3")
	ErrNoValidSignature  = errors.New("mandate: no valid signature from a signatory of the client organisation")
	ErrKeyNotFound       = errors.New("mandate: signer key not found")
	ErrVersionExists     = errors.New("mandate: version already exists")
	ErrNotFound          = errors.New("mandate: not found")
	ErrBadVersion        = errors.New("mandate: version must follow the latest stored version")
	ErrImmutableField    = errors.New("mandate: ID and organisation cannot change in an amendment")
	ErrNotCanonical      = errors.New("mandate: not canonically encodable")
	ErrInvalidRules      = errors.New("mandate: invalid rules of engagement")
)

// canonical is the signed form of a mandate. It is a dedicated struct, not
// model.Mandate, so that adding fields to the model never silently changes
// what past signatures cover.
//
// Excluded on purpose: Signatories (they sign this), and Suspended, an
// operational kill switch that must be flippable without invalidating the
// signatures.
type canonical struct {
	ID         string    `json:"id"`
	OrgID      string    `json:"org_id"`
	AssetIDs   []string  `json:"asset_ids"`  // sorted
	Exclusions []string  `json:"exclusions"` // sorted
	MaxLevel   int       `json:"max_level"`
	NotBefore  time.Time `json:"not_before"` // UTC
	NotAfter   time.Time `json:"not_after"`  // UTC
	Rules      struct {
		MaxRequestsPerSecond int      `json:"max_requests_per_second"`
		ForbiddenTechniques  []string `json:"forbidden_techniques"` // sorted
		SOCContact           string   `json:"soc_contact"`
		BlindTest            bool     `json:"blind_test"`
		FragileAllowed       bool     `json:"fragile_allowed"`
		// omitempty: a mandate without windows encodes exactly as before
		// this field existed, so signatures already given stay valid.
		FragileWindows []canonicalWindow `json:"fragile_windows,omitempty"`
	} `json:"rules"`
	Version int `json:"version"`
}

type canonicalWindow struct {
	ID          string    `json:"id"`
	AssetIDs    []string  `json:"asset_ids"` // sorted
	NotBefore   time.Time `json:"not_before"`
	NotAfter    time.Time `json:"not_after"`
	Responsible string    `json:"responsible"`
}

func canonicalWindows(in []model.MaintenanceWindow) []canonicalWindow {
	out := make([]canonicalWindow, 0, len(in))
	for _, w := range in {
		out = append(out, canonicalWindow{
			ID: w.ID, AssetIDs: sortedCopy(w.AssetIDs),
			NotBefore: w.NotBefore.UTC(), NotAfter: w.NotAfter.UTC(), Responsible: w.Responsible,
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

func sortedCopy(in []string) []string {
	out := append([]string{}, in...)
	sort.Strings(out)
	return out
}

// Canonical returns the deterministic byte encoding of every signed field of m.
// Slice order does not matter (sets are sorted); nil and empty slices encode
// alike.
//
// It fails, rather than encode lossily, when a string is not valid UTF-8
// (encoding/json would replace invalid bytes with U+FFFD, so two different
// mandates would share one encoding and one signature) or when a time is
// outside years 1..9999 (not representable in RFC 3339).
func Canonical(m model.Mandate) ([]byte, error) {
	if err := checkEncodable(m); err != nil {
		return nil, err
	}
	var c canonical
	c.ID, c.OrgID = m.ID, m.OrgID
	c.AssetIDs = sortedCopy(m.AssetIDs)
	c.Exclusions = sortedCopy(m.Exclusions)
	c.MaxLevel = int(m.MaxLevel)
	c.NotBefore, c.NotAfter = m.NotBefore.UTC(), m.NotAfter.UTC()
	c.Rules.MaxRequestsPerSecond = m.Rules.MaxRequestsPerSecond
	c.Rules.ForbiddenTechniques = sortedCopy(m.Rules.ForbiddenTechniques)
	c.Rules.SOCContact = m.Rules.SOCContact
	c.Rules.BlindTest = m.Rules.BlindTest
	c.Rules.FragileAllowed = m.Rules.FragileAllowed
	c.Rules.FragileWindows = canonicalWindows(m.Rules.FragileWindows)
	c.Version = m.Version
	b, err := json.Marshal(c)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrNotCanonical, err)
	}
	return append([]byte(canonicalPrefix), b...), nil
}

func checkEncodable(m model.Mandate) error {
	strs := []string{m.ID, m.OrgID, m.Rules.SOCContact}
	strs = append(strs, m.AssetIDs...)
	strs = append(strs, m.Exclusions...)
	strs = append(strs, m.Rules.ForbiddenTechniques...)
	for _, w := range m.Rules.FragileWindows {
		strs = append(strs, w.ID, w.Responsible)
		strs = append(strs, w.AssetIDs...)
		for _, t := range []time.Time{w.NotBefore, w.NotAfter} {
			if y := t.UTC().Year(); y < 1 || y > 9999 {
				return fmt.Errorf("%w: year %d out of range", ErrNotCanonical, y)
			}
		}
	}
	for _, s := range strs {
		if !utf8.ValidString(s) {
			return fmt.Errorf("%w: invalid UTF-8 in %q", ErrNotCanonical, s)
		}
	}
	for _, t := range []time.Time{m.NotBefore, m.NotAfter} {
		if y := t.UTC().Year(); y < 1 || y > 9999 {
			return fmt.Errorf("%w: year %d out of range", ErrNotCanonical, y)
		}
	}
	return nil
}

// SignerKey is a public key registered for a signatory of an organisation.
type SignerKey struct {
	OrgID     string
	Signer    string
	KeyID     string
	PublicKey ed25519.PublicKey
	Revoked   bool
}

// KeyStore looks up signatories' public keys. It must return ErrKeyNotFound
// (or any error) when no key with that ID is registered for that organisation.
type KeyStore interface {
	SignerKey(ctx context.Context, orgID, keyID string) (SignerKey, error)
}

// Sign signs m's canonical encoding. The returned Signature is not attached to
// m; the caller appends it to Signatories. SignedAt is informational only: it
// is not covered by the signature.
func Sign(m model.Mandate, signer, keyID string, priv ed25519.PrivateKey, now time.Time) (model.Signature, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return model.Signature{}, errors.New("mandate: invalid Ed25519 private key")
	}
	if signer == "" || keyID == "" {
		return model.Signature{}, fmt.Errorf("%w: signer and key ID", ErrMissingField)
	}
	msg, err := Canonical(m)
	if err != nil {
		return model.Signature{}, err
	}
	return model.Signature{
		Signer:    signer,
		KeyID:     keyID,
		SignedAt:  now.UTC(),
		Signature: ed25519.Sign(priv, msg),
	}, nil
}

// Validator validates mandates against the organisations' registered keys.
type Validator struct {
	Keys KeyStore
}

// VerifySignature checks one signature on m against the key registered for
// m.OrgID: the key must exist for that organisation, belong to the named
// signer, not be revoked, and verify over m's current canonical encoding.
func (v *Validator) VerifySignature(ctx context.Context, m model.Mandate, sig model.Signature) error {
	key, err := v.Keys.SignerKey(ctx, m.OrgID, sig.KeyID)
	if err != nil {
		return fmt.Errorf("%w: key %q: %v", ErrKeyNotFound, sig.KeyID, err)
	}
	switch {
	case key.OrgID != m.OrgID:
		return fmt.Errorf("mandate: key %q belongs to another organisation", sig.KeyID)
	case key.KeyID != sig.KeyID || key.Signer != sig.Signer:
		return fmt.Errorf("mandate: key %q is not registered for signer %q", sig.KeyID, sig.Signer)
	case key.Revoked:
		return fmt.Errorf("mandate: key %q is revoked", sig.KeyID)
	case !pqsig.ValidPublicKey(key.PublicKey):
		return fmt.Errorf("mandate: key %q is malformed", sig.KeyID)
	}
	msg, err := Canonical(m)
	if err != nil {
		return err
	}
	if !pqsig.VerifyAny(key.PublicKey, "ghost.mandate.v1", msg, sig.Signature) {
		return fmt.Errorf("mandate: signature by %q does not verify", sig.Signer)
	}
	return nil
}

// Validate checks that m is well formed and validly signed at time now:
//   - ID, organisation and at least one asset are set, no asset ID is empty,
//     Version >= 1, the mandate is canonically encodable;
//   - MaxRequestsPerSecond is not negative;
//   - MaxLevel is L1..L5;
//   - NotBefore < NotAfter and the mandate has not expired (NotAfter > now);
//     a mandate whose window has not started yet is valid;
//   - SOCContact is set when MaxLevel >= L3;
//   - at least one signature is valid for a signatory of m.OrgID.
//
// Invalid extra signatures do not fail validation as long as one is valid.
// Validate does not look at Suspended or whether the window is open: that is
// the decision point's job (model.Mandate.ActiveAt).
func (v *Validator) Validate(ctx context.Context, m model.Mandate, now time.Time) error {
	switch {
	case m.ID == "":
		return fmt.Errorf("%w: ID", ErrMissingField)
	case m.OrgID == "":
		return fmt.Errorf("%w: organisation", ErrMissingField)
	case len(m.AssetIDs) == 0:
		return fmt.Errorf("%w: assets", ErrMissingField)
	case slices.Contains(m.AssetIDs, ""):
		return fmt.Errorf("%w: empty asset ID", ErrMissingField)
	case m.Version < 1:
		return fmt.Errorf("%w: version", ErrMissingField)
	case m.Rules.MaxRequestsPerSecond < 0:
		return fmt.Errorf("%w: negative rate", ErrInvalidRules)
	case !validWindows(m):
		return fmt.Errorf("%w: maintenance window", ErrInvalidRules)
	case !m.MaxLevel.Valid():
		return fmt.Errorf("%w: %v", ErrInvalidLevel, m.MaxLevel)
	case m.NotBefore.IsZero() || m.NotAfter.IsZero() || !m.NotBefore.Before(m.NotAfter):
		return ErrInvalidWindow
	case !now.Before(m.NotAfter):
		return ErrExpired
	case m.MaxLevel >= model.L3 && strings.TrimSpace(m.Rules.SOCContact) == "":
		return ErrSOCContactMissing
	}
	if err := checkEncodable(m); err != nil {
		return err
	}
	var reasons []string
	for _, sig := range m.Signatories {
		err := v.VerifySignature(ctx, m, sig)
		if err == nil {
			return nil
		}
		reasons = append(reasons, err.Error())
	}
	if len(reasons) == 0 {
		return ErrNoValidSignature
	}
	return fmt.Errorf("%w (%s)", ErrNoValidSignature, strings.Join(reasons, "; "))
}

// validWindows checks the maintenance windows of the rules of engagement
// (§12.2): each is well formed, has a unique ID, and lists only assets of the
// mandate.
func validWindows(m model.Mandate) bool {
	seen := map[string]bool{}
	for _, w := range m.Rules.FragileWindows {
		if !w.ValidWindow() || seen[w.ID] {
			return false
		}
		seen[w.ID] = true
		for _, a := range w.AssetIDs {
			if !slices.Contains(m.AssetIDs, a) {
				return false
			}
		}
	}
	return true
}

// SignHybrid is Sign with a hybrid key (Ed25519 + ML-DSA-65): the
// organisation registers the hybrid public key bytes as the signer key.
func SignHybrid(m model.Mandate, signer, keyID string, k *pqsig.PrivateKey, now time.Time) (model.Signature, error) {
	if k == nil || signer == "" || keyID == "" {
		return model.Signature{}, fmt.Errorf("%w: signer, key ID and key", ErrMissingField)
	}
	msg, err := Canonical(m)
	if err != nil {
		return model.Signature{}, err
	}
	sig, err := k.Sign("ghost.mandate.v1", msg)
	if err != nil {
		return model.Signature{}, err
	}
	return model.Signature{Signer: signer, KeyID: keyID, SignedAt: now.UTC(), Signature: sig}, nil
}
