// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package cabinet

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"github.com/SamGhosted/SENTINEL/ghost/internal/pqsig"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/audit"
)

// SealFormat identifies a detached seal.
const SealFormat = "ghost.cabinet.seal.v1"

// Seal is a detached Ed25519 signature over a rendered report.
type Seal struct {
	Format    string `json:"format"`
	FileSHA   string `json:"file_sha256"`
	KeyID     string `json:"key_id"`
	SignedAt  string `json:"signed_at"`
	Signature string `json:"signature"`
}

func sealMessage(fileSHA, keyID, at string) []byte {
	return []byte(SealFormat + "\x00" + fileSHA + "\x00" + keyID + "\x00" + at)
}

// SealBytes signs a rendered document (standard library Ed25519).
func SealBytes(doc []byte, priv ed25519.PrivateKey, now time.Time) Seal {
	sum := sha256.Sum256(doc)
	pub := priv.Public().(ed25519.PublicKey)
	s := Seal{Format: SealFormat, FileSHA: hex.EncodeToString(sum[:]), KeyID: audit.KeyIDOf(pub), SignedAt: now.UTC().Format(time.RFC3339)}
	s.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(priv, sealMessage(s.FileSHA, s.KeyID, s.SignedAt)))
	return s
}

// Verify checks a document against its seal and a trusted public key.
func Verify(doc, sealJSON []byte, pub ed25519.PublicKey) (Seal, error) {
	var s Seal
	if err := json.Unmarshal(sealJSON, &s); err != nil || s.Format != SealFormat {
		return Seal{}, errors.New("cabinet: not a report seal")
	}
	sum := sha256.Sum256(doc)
	if hex.EncodeToString(sum[:]) != s.FileSHA {
		return Seal{}, errors.New("cabinet: the document was modified after sealing")
	}
	if s.KeyID != audit.KeyIDOf(pub) {
		return Seal{}, errors.New("cabinet: sealed by another key")
	}
	sig, err := base64.StdEncoding.DecodeString(s.Signature)
	if err != nil || !pqsig.VerifyAny(pub, "ghost.cabinet.v1", sealMessage(s.FileSHA, s.KeyID, s.SignedAt), sig) {
		return Seal{}, errors.New("cabinet: invalid signature")
	}
	return s, nil
}

// SealHybrid is SealBytes signed post-quantum (Ed25519 + ML-DSA-65); the
// seal verifies with Verify and the hybrid public key bytes.
func SealHybrid(doc []byte, k *pqsig.PrivateKey, now time.Time) (Seal, error) {
	sum := sha256.Sum256(doc)
	s := Seal{Format: SealFormat, FileSHA: hex.EncodeToString(sum[:]), KeyID: audit.KeyIDOf(k.Public().Bytes()), SignedAt: now.UTC().Format(time.RFC3339)}
	sig, err := k.Sign("ghost.cabinet.v1", sealMessage(s.FileSHA, s.KeyID, s.SignedAt))
	if err != nil {
		return Seal{}, err
	}
	s.Signature = base64.StdEncoding.EncodeToString(sig)
	return s, nil
}
