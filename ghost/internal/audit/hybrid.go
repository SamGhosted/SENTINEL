// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package audit

import (
	"crypto/ed25519"
	"encoding/pem"
	"fmt"

	"github.com/SamGhosted/SENTINEL/ghost/internal/pqsig"
)

// HybridContext separates checkpoint signatures from every other use of
// a hybrid key.
const HybridContext = "ghost.audit.checkpoint.v1"

// HybridSigner signs checkpoints with Ed25519 and ML-DSA-65 together
// (pqsig): a checkpoint stays unforgeable if either algorithm is broken,
// including by a quantum computer (P9, A3). Once a ledger carries a hybrid
// checkpoint, a later classical-only one is refused.
type HybridSigner struct {
	k   *pqsig.PrivateKey
	ctx string
}

// NewHybridSigner wraps a hybrid private key.
func NewHybridSigner(k *pqsig.PrivateKey) *HybridSigner {
	return &HybridSigner{k: k, ctx: HybridContext}
}

// NewHybridSignerContext signs under another context, for a journal that
// is not the ledger (domain separation between the two uses of one key).
func NewHybridSignerContext(k *pqsig.PrivateKey, context string) *HybridSigner {
	return &HybridSigner{k: k, ctx: context}
}

// KeyID implements Signer.
func (s *HybridSigner) KeyID() string { return s.k.Public().KeyID() }

// Sign implements Signer.
func (s *HybridSigner) Sign(digest []byte) ([]byte, error) { return s.k.Sign(s.ctx, digest) }

// Public returns the hybrid verification key.
func (s *HybridSigner) Public() *pqsig.PublicKey { return s.k.Public() }

const pemHybridPublicKey = "GHOST HYBRID PUBLIC KEY"

// MarshalHybridPublicKeyPEM encodes a hybrid key as a PEM block that sits
// next to the Ed25519 key in ledger-pub.pem. ParsePublicKeysPEM skips it,
// so programs that only know Ed25519 keep working.
func MarshalHybridPublicKeyPEM(pub *pqsig.PublicKey) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: pemHybridPublicKey, Bytes: pub.Bytes()})
}

// ParseLedgerKeysPEM reads the ledger verification keys: Ed25519 keys and
// hybrid keys. A hybrid key travels in the returned slice as its encoded
// bytes (longer than an Ed25519 key); the ledger verification functions of
// this package recognize it by its length. Pass the result only to them,
// never to ed25519.Verify.
func ParseLedgerKeysPEM(data []byte) ([]ed25519.PublicKey, error) {
	var keys []ed25519.PublicKey
	rest := data
	for {
		var blk *pem.Block
		blk, rest = pem.Decode(rest)
		if blk == nil {
			break
		}
		if blk.Type != pemHybridPublicKey {
			continue
		}
		if _, err := pqsig.NewPublicKey(blk.Bytes); err != nil {
			return nil, fmt.Errorf("audit: hybrid public key: %w", err)
		}
		keys = append(keys, ed25519.PublicKey(append([]byte(nil), blk.Bytes...)))
	}
	ed, err := parseEd25519PEM(data)
	if err != nil && len(keys) == 0 {
		return nil, err
	}
	return append(ed, keys...), nil
}

// HybridFromEd25519 derives the hybrid key whose Ed25519 half is priv and
// whose ML-DSA-65 seed comes from priv's seed through HKDF-SHA256, so an
// instance keeps a single key file. A quantum attacker who recovers the
// Ed25519 scalar from the public key does not learn the seed, so the
// ML-DSA half stays out of reach.
func HybridFromEd25519(priv ed25519.PrivateKey) (*pqsig.PrivateKey, error) {
	return pqsig.FromEd25519(priv, "ghost.audit.hybrid.mldsa65.v1")
}

// PublicKeyBytes returns the hybrid key in the form the key lists of this
// package carry (see ParseLedgerKeysPEM).
func (s *HybridSigner) PublicKeyBytes() ed25519.PublicKey {
	return ed25519.PublicKey(s.k.Public().Bytes())
}

// KeyIDOfAny is KeyIDOf for an Ed25519 key and the hybrid key id for a
// hybrid key carried as bytes.
func KeyIDOfAny(pub ed25519.PublicKey) string {
	if len(pub) == pqsig.PublicKeySize {
		if h, err := pqsig.NewPublicKey(pub); err == nil {
			return h.KeyID()
		}
		return ""
	}
	return KeyIDOf(pub)
}

// VerifyDigest checks a signature made by an Ed25519Signer or a
// HybridSigner over digest (crypto agility: the key decides the
// algorithm). It never panics on a key of unexpected length.
func VerifyDigest(pub ed25519.PublicKey, digest, sig []byte) bool {
	switch len(pub) {
	case ed25519.PublicKeySize:
		return ed25519.Verify(pub, digest, sig)
	case pqsig.PublicKeySize:
		h, err := pqsig.NewPublicKey(pub)
		return err == nil && h.Verify(HybridContext, digest, sig) == nil
	}
	return false
}

// MarshalAnyPublicKeyPEM encodes an Ed25519 or a hybrid key.
func MarshalAnyPublicKeyPEM(pub ed25519.PublicKey) ([]byte, error) {
	if len(pub) == pqsig.PublicKeySize {
		h, err := pqsig.NewPublicKey(pub)
		if err != nil {
			return nil, err
		}
		return MarshalHybridPublicKeyPEM(h), nil
	}
	return MarshalPublicKeyPEM(pub)
}
