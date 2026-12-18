// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

// Package updater keeps GHOST's knowledge bases up to date (evolution E21):
// the vulnerability indexes, the CISA KEV catalogue, the EPSS scores and
// the threat intelligence pack.
//
// Only the separate ghost-updater service touches the network (decision
// D40: the engines stay offline). It downloads signed bases through a
// Fetcher (an HTTPS mirror, or a directory: removable media for isolated
// networks), and for each one:
//
//   - verifies the Ed25519 signature of the envelope against the trusted
//     keys (no key, no install), its size and its digest;
//   - parses the whole content with the reader GHOST itself uses (a base
//     that would fail later is refused now);
//   - refuses a version older than or equal to the installed one (no
//     replay of an old base);
//   - writes it atomically, keeps the previous version for a rollback,
//     and never leaves a base half replaced;
//   - on any failure, keeps the base in service and raises an alert;
//   - after an install, has the stored inventories reassessed offline, and
//     raises an immediate alert when a new KEV entry concerns one of them.
//
// Its state (version, source, date, next update, last error) is a file the
// console reads for its "Bases et mises à jour" view; the console's "update
// now" button only leaves a request there: the console never fetches.
package updater

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/SamGhosted/SENTINEL/ghost/internal/pqsig"
	"regexp"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/threatintel"
)

// EnvelopeFormat identifies a signed base.
const EnvelopeFormat = "ghost.base.v1"

// MaxEnvelopeBytes bounds an envelope (the payload is base64 inside).
const MaxEnvelopeBytes = 512 << 20

// Envelope carries one version of one base, signed by its publisher (the
// GHOST editor in SaaS mode, or the administrator's own key on an isolated
// network).
type Envelope struct {
	Format    string    `json:"format"`
	Base      string    `json:"base"`    // e.g. "kev", "epss", "osv-Debian_12", "intel"
	Version   string    `json:"version"` // UTC, sortable: 20261127T060000Z
	Created   time.Time `json:"created"`
	Previous  string    `json:"previous,omitempty"`
	Source    string    `json:"source"` // where the publisher took it from (URL or name)
	Size      int64     `json:"size"`
	SHA256    string    `json:"sha256"`  // of Payload
	Payload   []byte    `json:"payload"` // the base file itself (base64 in JSON)
	Signature *Sig      `json:"signature,omitempty"`
}

// Sig is the signature of an envelope.
type Sig struct {
	KeyID string `json:"key_id"`
	Value string `json:"value"` // base64 Ed25519 over SigningBytes
}

// VersionRE is the form of a base version.
var VersionRE = regexp.MustCompile(`^[0-9]{8}T[0-9]{6}Z$`)

// BaseRE is the form of a base name.
var BaseRE = regexp.MustCompile(`^[a-z][a-z0-9-]{0,15}(-[A-Za-z0-9_.]{1,48})?$`)

// SigningBytes is what is signed: the envelope without its signature,
// behind a domain prefix so that the key signs nothing else.
func (e Envelope) SigningBytes() []byte {
	e.Signature = nil
	b, _ := json.Marshal(e)
	return append([]byte("ghost/base/v1\x00"), b...)
}

// Seal builds and signs an envelope for payload.
func Seal(base, version, source string, created time.Time, previous string, payload []byte, keyID string, priv ed25519.PrivateKey) (Envelope, error) {
	sum := sha256.Sum256(payload)
	e := Envelope{Format: EnvelopeFormat, Base: base, Version: version, Created: created.UTC().Truncate(time.Second),
		Previous: previous, Source: source, Size: int64(len(payload)), SHA256: hex.EncodeToString(sum[:]), Payload: payload}
	if err := e.check(); err != nil {
		return Envelope{}, err
	}
	e.Signature = &Sig{KeyID: keyID, Value: base64.StdEncoding.EncodeToString(ed25519.Sign(priv, e.SigningBytes()))}
	return e, nil
}

// SealHybrid is Seal signed post-quantum (Ed25519 + ML-DSA-65).
func SealHybrid(base, version, source string, created time.Time, previous string, payload []byte, keyID string, k *pqsig.PrivateKey) (Envelope, error) {
	sum := sha256.Sum256(payload)
	e := Envelope{Format: EnvelopeFormat, Base: base, Version: version, Created: created.UTC().Truncate(time.Second),
		Previous: previous, Source: source, Size: int64(len(payload)), SHA256: hex.EncodeToString(sum[:]), Payload: payload}
	if err := e.check(); err != nil {
		return Envelope{}, err
	}
	sig, err := k.Sign(EnvelopeContext, e.SigningBytes())
	if err != nil {
		return Envelope{}, err
	}
	e.Signature = &Sig{KeyID: keyID, Value: base64.StdEncoding.EncodeToString(sig)}
	return e, nil
}

// HybridLabel derives the publisher's hybrid key from its Ed25519 key.
const HybridLabel = "ghost.updater.mldsa65.v1"

// EnvelopeContext separates hybrid base signatures from other uses of a key.
const EnvelopeContext = "ghost.updater.base.v1"

// ErrUntrusted refuses an envelope whose signature does not verify.
var ErrUntrusted = errors.New("updater: the base signature does not verify against a trusted key")

// Open parses an envelope and verifies its signature, size and digest. It
// does not judge the content (see Kind.Validate).
func Open(raw []byte, trusted threatintel.Trusted) (Envelope, error) {
	if len(raw) == 0 || len(raw) > MaxEnvelopeBytes {
		return Envelope{}, errors.New("updater: base empty or too large")
	}
	var e Envelope
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&e); err != nil {
		return Envelope{}, fmt.Errorf("updater: base: %w", err)
	}
	if e.Signature == nil {
		return Envelope{}, ErrUntrusted
	}
	pub, ok := trusted[e.Signature.KeyID]
	sig, err := base64.StdEncoding.DecodeString(e.Signature.Value)
	if !ok || err != nil || !pqsig.VerifyAny(pub, EnvelopeContext, e.SigningBytes(), sig) {
		return Envelope{}, ErrUntrusted
	}
	if err := e.check(); err != nil {
		return Envelope{}, err
	}
	return e, nil
}

func (e Envelope) check() error {
	if e.Format != EnvelopeFormat {
		return errors.New("updater: not a " + EnvelopeFormat + " base")
	}
	if !BaseRE.MatchString(e.Base) || !VersionRE.MatchString(e.Version) || (e.Previous != "" && !VersionRE.MatchString(e.Previous)) {
		return errors.New("updater: invalid base name or version")
	}
	if len(e.Source) > 512 {
		return errors.New("updater: source too long")
	}
	sum := sha256.Sum256(e.Payload)
	if e.Size != int64(len(e.Payload)) || e.SHA256 != hex.EncodeToString(sum[:]) || e.Size == 0 {
		return errors.New("updater: the content does not match its size or digest")
	}
	return nil
}
