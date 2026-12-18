// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

// Package pqsig provides hybrid post-quantum signatures: Ed25519 (RFC 8032)
// combined with ML-DSA-65 (FIPS 204), both from the Go standard library.
// Nothing is re-implemented here: this package only fixes the encoding and
// the rule that a signature is valid only if BOTH components verify, so
// authenticity holds as long as either algorithm remains unbroken (classical
// cryptanalysis of one, or a quantum computer breaking Ed25519).
//
// Encodings (fixed lengths, no parsing ambiguity):
//
//	public key: 0x01 | Ed25519 public key (32) | ML-DSA-65 public key (1952)
//	signature:  0x01 | Ed25519 signature (64)  | ML-DSA-65 signature (3309)
//	seed:       0x01 | Ed25519 seed (32)       | ML-DSA-65 seed (32)
//
// Domain separation: every signature is bound to a caller-chosen context
// (for example "ghost.audit.checkpoint"), so a signature made for one format
// can never be replayed as another. Ed25519 signs the framed message
// "ghost.pqsig.v1" | len(context) | context | message; ML-DSA signs the
// message with the FIPS 204 context string set to the same framing prefix.
package pqsig

import (
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"sync"
	"time"
)

// Version is the leading byte of every encoding produced by this package.
const Version byte = 0x01

// Algorithm is the identifier to record next to a hybrid signature in
// signed formats (crypto agility: a verifier selects the algorithm from it).
const Algorithm = "ed25519+mldsa65"

const (
	edSeedSize = ed25519.SeedSize
	mlSeedSize = mldsa.PrivateKeySize

	// PublicKeySize is the length of an encoded public key.
	PublicKeySize = 1 + ed25519.PublicKeySize + mldsa.MLDSA65PublicKeySize
	// SignatureSize is the length of an encoded signature.
	SignatureSize = 1 + ed25519.SignatureSize + mldsa.MLDSA65SignatureSize
	// SeedSize is the length of an encoded private seed.
	SeedSize = 1 + edSeedSize + mlSeedSize

	domain = "ghost.pqsig.v1"
	// maxContext keeps the context within ML-DSA's 255-byte limit once
	// framed with the domain and its length byte.
	maxContext = 255 - len(domain) - 1
)

var (
	ErrInvalidKey       = errors.New("pqsig: invalid key")
	ErrInvalidContext   = errors.New("pqsig: invalid context")
	ErrInvalidSignature = errors.New("pqsig: invalid signature")
)

// PrivateKey holds both private keys. It is safe for concurrent use.
type PrivateKey struct {
	ed   ed25519.PrivateKey
	ml   *mldsa.PrivateKey
	seed []byte
	pub  *PublicKey
}

// PublicKey holds both verification keys.
type PublicKey struct {
	ed  ed25519.PublicKey
	ml  *mldsa.PublicKey
	raw []byte
}

// GenerateKey creates a new hybrid key pair from the system random source.
func GenerateKey() (*PrivateKey, error) {
	seed := make([]byte, SeedSize)
	seed[0] = Version
	if _, err := rand.Read(seed[1:]); err != nil {
		return nil, err
	}
	return NewPrivateKey(seed)
}

// NewPrivateKey restores a key pair from an encoded seed (see Seed).
func NewPrivateKey(seed []byte) (*PrivateKey, error) {
	if len(seed) != SeedSize || seed[0] != Version {
		return nil, ErrInvalidKey
	}
	ed := ed25519.NewKeyFromSeed(seed[1 : 1+edSeedSize])
	ml, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), seed[1+edSeedSize:])
	if err != nil {
		return nil, ErrInvalidKey
	}
	raw := make([]byte, 0, PublicKeySize)
	raw = append(raw, Version)
	raw = append(raw, ed.Public().(ed25519.PublicKey)...)
	raw = append(raw, ml.PublicKey().Bytes()...)
	pub, err := NewPublicKey(raw)
	if err != nil {
		return nil, err
	}
	return &PrivateKey{ed: ed, ml: ml, seed: append([]byte(nil), seed...), pub: pub}, nil
}

// Seed returns the encoded private seed, for storage in a vault or an HSM
// wrapper. Treat it as secret.
func (k *PrivateKey) Seed() []byte { return append([]byte(nil), k.seed...) }

// Public returns the verification key.
func (k *PrivateKey) Public() *PublicKey { return k.pub }

// Sign signs message under context. Both components are produced; ML-DSA
// uses its hedged (randomized) mode.
func (k *PrivateKey) Sign(context string, message []byte) ([]byte, error) {
	prefix, err := frame(context)
	if err != nil {
		return nil, err
	}
	edSig := ed25519.Sign(k.ed, append(append([]byte(nil), prefix...), message...))
	mlSig, err := k.ml.Sign(nil, message, &mldsa.Options{Context: string(prefix)})
	if err != nil {
		return nil, err
	}
	out := make([]byte, 0, SignatureSize)
	out = append(out, Version)
	out = append(out, edSig...)
	return append(out, mlSig...), nil
}

// NewPublicKey decodes an encoded public key.
func NewPublicKey(raw []byte) (*PublicKey, error) {
	if len(raw) != PublicKeySize || raw[0] != Version {
		return nil, ErrInvalidKey
	}
	ml, err := mldsa.NewPublicKey(mldsa.MLDSA65(), raw[1+ed25519.PublicKeySize:])
	if err != nil {
		return nil, ErrInvalidKey
	}
	ed := ed25519.PublicKey(append([]byte(nil), raw[1:1+ed25519.PublicKeySize]...))
	return &PublicKey{ed: ed, ml: ml, raw: append([]byte(nil), raw...)}, nil
}

// Bytes returns the encoded public key.
func (p *PublicKey) Bytes() []byte { return append([]byte(nil), p.raw...) }

// Equal reports whether two public keys are identical.
func (p *PublicKey) Equal(o *PublicKey) bool {
	return o != nil && subtle.ConstantTimeCompare(p.raw, o.raw) == 1
}

// KeyID derives a stable identifier from the whole encoded key, prefixed
// with the algorithm so it never collides with a classical key id.
func (p *PublicKey) KeyID() string {
	sum := sha256.Sum256(p.raw)
	return Algorithm + ":" + hex.EncodeToString(sum[:8])
}

// Verify checks sig over message under context. It returns nil only if
// both the Ed25519 and the ML-DSA-65 signatures are valid.
func (p *PublicKey) Verify(context string, message, sig []byte) error {
	prefix, err := frame(context)
	if err != nil {
		return err
	}
	if len(sig) != SignatureSize || sig[0] != Version {
		return ErrInvalidSignature
	}
	edSig := sig[1 : 1+ed25519.SignatureSize]
	mlSig := sig[1+ed25519.SignatureSize:]
	edOK := ed25519.Verify(p.ed, append(append([]byte(nil), prefix...), message...), edSig)
	mlErr := mldsa.Verify(p.ml, message, mlSig, &mldsa.Options{Context: string(prefix)})
	if !edOK || mlErr != nil {
		return ErrInvalidSignature
	}
	return nil
}

// frame builds the domain-separation prefix for context.
func frame(context string) ([]byte, error) {
	if context == "" || len(context) > maxContext {
		return nil, ErrInvalidContext
	}
	b := make([]byte, 0, len(domain)+1+len(context))
	b = append(b, domain...)
	b = append(b, byte(len(context))) // #nosec G115 -- len(context) <= maxContext < 256, checked above
	return append(b, context...), nil
}

// VerifyAny checks sig over message with pub, choosing the algorithm from
// the key (crypto agility, P9 A2): a 32-byte key is Ed25519 (message
// signed as is, as before the migration), a key of PublicKeySize is hybrid
// (signed under context). Any other key is refused; it never panics.
func VerifyAny(pub []byte, context string, message, sig []byte) bool {
	return VerifyAnyAt(pub, context, message, sig, time.Now())
}

// VerifyAnyAt is VerifyAny for a signature made at a recorded time (a
// journal's history stays verifiable after its algorithm is retired; the
// no-downgrade rule of each journal stops a forged older-style record).
func VerifyAnyAt(pub []byte, context string, message, sig []byte, at time.Time) bool {
	if currentRetirement().Check(pub, at) != nil {
		return false
	}
	switch len(pub) {
	case ed25519.PublicKeySize:
		return ed25519.Verify(ed25519.PublicKey(pub), message, sig)
	case PublicKeySize:
		p, err := NewPublicKey(pub)
		return err == nil && p.Verify(context, message, sig) == nil
	}
	return false
}

// ValidPublicKey reports whether raw is an Ed25519 or a hybrid public key.
func ValidPublicKey(raw []byte) bool {
	if len(raw) == ed25519.PublicKeySize {
		return true
	}
	_, err := NewPublicKey(raw)
	return err == nil
}

// FromEd25519 derives the hybrid key whose Ed25519 half is priv and whose
// ML-DSA-65 seed comes from priv's seed through HKDF-SHA256 under label,
// so one stored key yields its post-quantum counterpart. A quantum
// attacker who recovers the Ed25519 scalar from the public key does not
// learn the seed, so the ML-DSA half stays out of reach.
func FromEd25519(priv ed25519.PrivateKey, label string) (*PrivateKey, error) {
	if len(priv) != ed25519.PrivateKeySize || label == "" {
		return nil, ErrInvalidKey
	}
	ml, err := hkdf.Key(sha256.New, priv.Seed(), nil, label, mlSeedSize)
	if err != nil {
		return nil, err
	}
	seed := append([]byte{Version}, priv.Seed()...)
	return NewPrivateKey(append(seed, ml...))
}

// AlgEd25519 names a classical-only Ed25519 key.
const AlgEd25519 = "ed25519"

// AlgorithmOf names the algorithm of a public key ("" if unknown).
func AlgorithmOf(pub []byte) string {
	switch {
	case len(pub) == ed25519.PublicKeySize:
		return AlgEd25519
	case ValidPublicKey(pub):
		return Algorithm
	}
	return ""
}

// Retirement lists retired algorithms (P9 A2): an algorithm is refused for
// signatures checked on or after its date. The list is data, so a signed
// intelligence pack can bring it forward without a new release.
type Retirement map[string]time.Time

// DefaultRetirement retires classical-only Ed25519 at the end of 2030,
// the horizon by which ANSSI and NIST expect signatures to be hybrid or
// post-quantum.
var DefaultRetirement = Retirement{AlgEd25519: time.Date(2031, 1, 1, 0, 0, 0, 0, time.UTC)}

// ErrRetired refuses a key whose algorithm is retired.
var ErrRetired = errors.New("pqsig: algorithm retired")

// Check refuses pub if its algorithm is unknown or retired at now.
func (r Retirement) Check(pub []byte, now time.Time) error {
	alg := AlgorithmOf(pub)
	if alg == "" {
		return ErrInvalidKey
	}
	if d, ok := r[alg]; ok && !now.Before(d) {
		return fmt.Errorf("%w: %s since %s", ErrRetired, alg, d.Format("2006-01-02"))
	}
	return nil
}

var (
	retireMu sync.RWMutex
	retired  = DefaultRetirement
)

func currentRetirement() Retirement {
	retireMu.RLock()
	defer retireMu.RUnlock()
	return retired
}

// Tighten applies a retirement list from a signed intelligence pack (P9
// B8): a date can only move earlier, never later, so a pack cannot
// re-allow an algorithm already retired.
func Tighten(r Retirement) {
	retireMu.Lock()
	defer retireMu.Unlock()
	next := Retirement{}
	for k, v := range retired {
		next[k] = v
	}
	for k, v := range r {
		if d, ok := next[k]; !ok || v.Before(d) {
			next[k] = v
		}
	}
	retired = next
}

// Retired returns the retirement list in force.
func Retired() Retirement {
	r := currentRetirement()
	out := Retirement{}
	for k, v := range r {
		out[k] = v
	}
	return out
}
