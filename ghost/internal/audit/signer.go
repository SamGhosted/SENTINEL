// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package audit

import (
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
)

// Ed25519Signer is a software-key Signer for development and tests. In
// production the key lives in an HSM behind the same Signer interface (D11).
type Ed25519Signer struct {
	priv ed25519.PrivateKey
	id   string
}

// NewEd25519Signer wraps an existing private key.
func NewEd25519Signer(priv ed25519.PrivateKey) (*Ed25519Signer, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return nil, errors.New("audit: invalid ed25519 private key")
	}
	pub := priv.Public().(ed25519.PublicKey)
	return &Ed25519Signer{priv: priv, id: KeyIDOf(pub)}, nil
}

// KeyID implements Signer.
func (s *Ed25519Signer) KeyID() string { return s.id }

// Sign implements Signer.
func (s *Ed25519Signer) Sign(digest []byte) ([]byte, error) {
	return ed25519.Sign(s.priv, digest), nil
}

// Public returns the verification key to hand to clients.
func (s *Ed25519Signer) Public() ed25519.PublicKey {
	return s.priv.Public().(ed25519.PublicKey)
}

// KeyIDOf derives the key id recorded in checkpoints: a truncated SHA-256 of
// the raw public key, so a verifier can match keys without trusting a label.
func KeyIDOf(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return "ed25519:" + hex.EncodeToString(sum[:8])
}

const pemPublicKey = "PUBLIC KEY"

// MarshalPublicKeyPEM encodes a public key as PKIX PEM (the format `openssl
// pkey -pubout` produces).
func MarshalPublicKeyPEM(pub ed25519.PublicKey) ([]byte, error) {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: pemPublicKey, Bytes: der}), nil
}

// ParsePublicKeysPEM reads one or more Ed25519 public keys from PEM data.
// Several keys let a verifier accept a ledger signed across a key rotation.
//
// Hybrid keys (GHOST HYBRID PUBLIC KEY blocks, see ParseLedgerKeysPEM)
// are returned after the Ed25519 keys; callers that check signatures
// themselves must match the key id first (KeyIDOf), which never equals a
// hybrid key's.
func ParsePublicKeysPEM(data []byte) ([]ed25519.PublicKey, error) { return ParseLedgerKeysPEM(data) }

func parseEd25519PEM(data []byte) ([]ed25519.PublicKey, error) {
	var keys []ed25519.PublicKey
	for {
		var blk *pem.Block
		blk, data = pem.Decode(data)
		if blk == nil {
			break
		}
		if blk.Type == pemHybridPublicKey {
			continue // read by ParseLedgerKeysPEM
		}
		if blk.Type != pemPublicKey {
			return nil, fmt.Errorf("audit: unexpected PEM block %q", blk.Type)
		}
		k, err := x509.ParsePKIXPublicKey(blk.Bytes)
		if err != nil {
			return nil, fmt.Errorf("audit: parse public key: %w", err)
		}
		pub, ok := k.(ed25519.PublicKey)
		if !ok {
			return nil, errors.New("audit: public key is not Ed25519")
		}
		keys = append(keys, pub)
	}
	if len(keys) == 0 {
		return nil, errors.New("audit: no public key found")
	}
	return keys, nil
}
