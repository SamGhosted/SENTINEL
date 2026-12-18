// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

// Package wire holds the byte-level conventions shared with the Rust core
// (sentinel-crypto): domain-separated Ed25519 signatures and length-prefixed
// SHA-256 digests. Only Go standard library cryptography is used.
package wire

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"errors"
)

// Domain labels (must match the Rust crates).
const (
	LabelAlert          = "sentinel/v1/alert"
	LabelCertDigest     = "sentinel/v1/cert-digest"
	LabelPackManifest   = "sentinel/v1/pack-manifest"
	LabelAccountAuth    = "sentinel/v1/account-auth"
	LabelParentApproval = "sentinel/v1/parent-approval"
	LabelRelayTake      = "sentinel/v1/relay-take"
)

// ErrLabel is returned for an empty or oversized label.
var ErrLabel = errors.New("wire: invalid label")

// Framed returns len(label) as one byte || label || msg, the exact message
// signed by sentinel_crypto::sign.
func Framed(label string, msg []byte) ([]byte, error) {
	if len(label) == 0 || len(label) > 255 {
		return nil, ErrLabel
	}
	out := make([]byte, 0, 1+len(label)+len(msg))
	out = append(out, byte(len(label)))
	out = append(out, label...)
	return append(out, msg...), nil
}

// Sign signs msg under label with an Ed25519 private key.
func Sign(key ed25519.PrivateKey, label string, msg []byte) ([]byte, error) {
	f, err := Framed(label, msg)
	if err != nil {
		return nil, err
	}
	return ed25519.Sign(key, f), nil
}

// Verify verifies a domain-separated Ed25519 signature.
func Verify(pub ed25519.PublicKey, label string, msg, sig []byte) bool {
	if len(pub) != ed25519.PublicKeySize || len(sig) != ed25519.SignatureSize {
		return false
	}
	f, err := Framed(label, msg)
	if err != nil {
		return false
	}
	return ed25519.Verify(pub, f, sig)
}

// SHA256Parts hashes each part prefixed by its 8-byte big-endian length
// (sentinel_crypto::hash::sha256_parts).
func SHA256Parts(parts ...[]byte) [32]byte {
	h := sha256.New()
	var l [8]byte
	for _, p := range parts {
		binary.BigEndian.PutUint64(l[:], uint64(len(p)))
		h.Write(l[:])
		h.Write(p)
	}
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}
