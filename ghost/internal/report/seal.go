// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package report

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/audit"
)

// SealedFormat identifies a signed report deliverable (docs/ghost/TODO-FINALISATION.md
// §E, "export de rapport signé"). It is a thin envelope around the exact
// bytes of Report.Marshal, plus a standard Ed25519 signature: no custom
// cryptography, the same algorithm and key machinery the audit ledger
// already uses (internal/audit), so a sealed report can be tied to the same
// trust root as the instance's ledger.
const SealedFormat = "ghost.report.sealed.v1"

// sealDomain separates this signature's digest from the ledger's own
// (internal/audit's checkpointDomain): a checkpoint signature can never be
// mistaken for, or replayed as, a report seal, and vice versa.
const sealDomain = "ghost-report-seal-v1"

// maxSealedReport bounds what VerifySealed and UnmarshalSealed will decode:
// generous for any real report, but not unbounded.
const maxSealedReport = 64 << 20

// Sealed is a signed report. Report holds the exact, unmodified bytes
// Report.Marshal produced. It is a Go []byte, which encoding/json always
// encodes as a base64 string: embedding it as nested JSON instead (a
// json.RawMessage) would let json.Marshal recompact and reindent it on every
// re-encoding, silently changing its bytes and invalidating the signature
// underneath the caller — base64 makes the exact signed bytes immune to
// that. KeyID and SignedAt are bound into the signature along with those
// bytes, so neither can be swapped onto another without invalidating it.
// PublicKeyPEM is a courtesy (a recipient with no other way to fetch the key
// can still check the signature cryptographically), never the trust decision
// itself: that is VerifySealed's trustedKeys argument, which the caller must
// obtain independently (normally the same ledger-pub.pem "ghostd verify"
// already uses for the instance that produced the report).
type Sealed struct {
	Format       string `json:"format"`
	Report       []byte `json:"report"` // base64 of Report.Marshal()'s exact bytes
	SignedAt     string `json:"signed_at"`
	KeyID        string `json:"key_id"`
	PublicKeyPEM string `json:"public_key_pem"`
	Signature    string `json:"signature"` // standard base64
}

// Seal signs rep's exact marshaled bytes with signer (audit.Ed25519Signer
// wraps a software key the same way "ghostd serve"/"ghostd assess" already
// load theirs; in production the same Signer interface is backed by an HSM,
// D11). pub must be signer's own public key: the seal is self-inconsistent,
// and refused by VerifySealed, otherwise.
func Seal(rep Report, signer audit.Signer, pub ed25519.PublicKey, now time.Time) (Sealed, error) {
	if signer == nil {
		return Sealed{}, errors.New("report: seal needs a signer")
	}
	if audit.KeyIDOfAny(pub) != signer.KeyID() {
		return Sealed{}, errors.New("report: the public key does not match the signer's key id")
	}
	repBytes, err := rep.Marshal()
	if err != nil {
		return Sealed{}, err
	}
	pubPEM, err := audit.MarshalAnyPublicKeyPEM(pub)
	if err != nil {
		return Sealed{}, err
	}
	signedAt := now.UTC().Format(time.RFC3339)
	sig, err := signer.Sign(sealDigest(repBytes, signer.KeyID(), signedAt))
	if err != nil {
		return Sealed{}, fmt.Errorf("report: sign: %w", err)
	}
	return Sealed{
		Format: SealedFormat, Report: repBytes, SignedAt: signedAt,
		KeyID: signer.KeyID(), PublicKeyPEM: string(pubPEM), Signature: base64.StdEncoding.EncodeToString(sig),
	}, nil
}

// Marshal encodes the sealed report deterministically.
func (s Sealed) Marshal() ([]byte, error) { return json.MarshalIndent(s, "", "  ") }

// UnmarshalSealed decodes a sealed report, rejecting anything unknown,
// oversized or not the declared format, before any signature check.
func UnmarshalSealed(data []byte) (Sealed, error) {
	if len(data) > maxSealedReport {
		return Sealed{}, fmt.Errorf("report: sealed document larger than %d bytes", maxSealedReport)
	}
	var s Sealed
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&s); err != nil {
		return Sealed{}, fmt.Errorf("report: not a sealed report: %w", err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return Sealed{}, errors.New("report: unexpected data after the sealed report")
	}
	if s.Format != SealedFormat {
		return Sealed{}, fmt.Errorf("report: unexpected format %q (want %s)", s.Format, SealedFormat)
	}
	if len(s.Report) == 0 || s.KeyID == "" || s.Signature == "" {
		return Sealed{}, errors.New("report: incomplete sealed report")
	}
	if _, err := time.Parse(time.RFC3339, s.SignedAt); err != nil {
		return Sealed{}, fmt.Errorf("report: invalid signed_at: %w", err)
	}
	return s, nil
}

// VerifySealed checks s's signature against trustedKeys — the public keys
// the verifier actually trusts, never s.PublicKeyPEM by itself (a sealed
// report can claim any key; trust comes only from a key the verifier
// obtained some other way, e.g. the instance's own ledger-pub.pem). On
// success it returns the decoded Report, built directly from the exact
// bytes that were signed.
func VerifySealed(s Sealed, trustedKeys []ed25519.PublicKey) (Report, error) {
	sig, err := base64.StdEncoding.DecodeString(s.Signature)
	if err != nil {
		return Report{}, fmt.Errorf("report: signature: %w", err)
	}
	digest := sealDigest(s.Report, s.KeyID, s.SignedAt)
	var matched bool
	for _, pub := range trustedKeys {
		if audit.KeyIDOfAny(pub) == s.KeyID && audit.VerifyDigest(pub, digest, sig) {
			matched = true
			break
		}
	}
	if !matched {
		return Report{}, errors.New("report: signature does not verify against a trusted key")
	}
	var rep Report
	if err := json.Unmarshal(s.Report, &rep); err != nil {
		return Report{}, fmt.Errorf("report: sealed report payload: %w", err)
	}
	return rep, nil
}

// sealDigest is what Seal signs: domain tag, then the signer's own key id and
// the signing time (so neither can be swapped onto another signature), then
// the exact report bytes. Fixed-width length prefixes, independent of JSON
// formatting — the same construction internal/audit uses for checkpoints.
func sealDigest(reportBytes []byte, keyID, signedAt string) []byte {
	h := sha256.New()
	putSealString(h, sealDomain)
	putSealString(h, keyID)
	putSealString(h, signedAt)
	h.Write(reportBytes)
	return h.Sum(nil)
}

func putSealString(h hash.Hash, s string) {
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], uint64(len(s)))
	h.Write(b[:])
	h.Write([]byte(s))
}
