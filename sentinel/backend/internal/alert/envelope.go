// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package alert

import (
	"encoding/binary"
	"encoding/json"
	"errors"

	"github.com/SamGhosted/SENTINEL/sentinel/backend/internal/wire"
)

// Signer signs domain-separated messages with an issuer key that the
// caller never sees (isolated signer, see package signer).
type Signer interface {
	// SignAlert returns the Ed25519 signature of wire.Framed(LabelAlert, msg).
	SignAlert(msg []byte) ([]byte, error)
	// PublicKeyHex returns the issuer public key (hex) for consistency checks.
	PublicKeyHex() string
}

// Envelope builds "SAL1" | issuer ref | u32 len | payload | sig, exactly as
// sentinel_alert::envelope::SignedAlert::encode.
func Envelope(cert *Cert, s Signer, a *Alert, now uint64, embedCert bool) ([]byte, error) {
	a.Normalize()
	if err := a.Validate(); err != nil {
		return nil, err
	}
	if err := cert.CheckJurisdiction(a, now); err != nil {
		return nil, err
	}
	if s.PublicKeyHex() != cert.Body.Key {
		return nil, errors.New("signer key does not match the certificate")
	}
	payload, err := json.Marshal(a)
	if err != nil {
		return nil, err
	}
	if len(payload) > MaxPayload {
		return nil, errors.New("payload too large")
	}
	d := cert.Digest()
	msg := append(append([]byte{}, d[:]...), payload...)
	sig, err := s.SignAlert(msg)
	if err != nil {
		return nil, err
	}
	out := []byte(envelopeMagic)
	if embedCert {
		out = append(out, 0)
		out = binary.BigEndian.AppendUint16(out, uint16(len(cert.Raw)))
		out = append(out, cert.Raw...)
	} else {
		out = append(out, 1)
		out = append(out, d[:]...)
	}
	out = binary.BigEndian.AppendUint32(out, uint32(len(payload)))
	out = append(out, payload...)
	return append(out, sig...), nil
}

// VerifyEnvelopeSignature checks the issuer signature of an envelope
// produced with an embedded certificate (backend self-check).
func VerifyEnvelopeSignature(env []byte) bool {
	if len(env) < 7 || string(env[:4]) != envelopeMagic || env[4] != 0 {
		return false
	}
	n := int(binary.BigEndian.Uint16(env[5:7]))
	if len(env) < 7+n+4 {
		return false
	}
	cert, err := ParseCert(env[7 : 7+n])
	if err != nil {
		return false
	}
	i := 7 + n
	pl := int(binary.BigEndian.Uint32(env[i : i+4]))
	if len(env) != i+4+pl+64 {
		return false
	}
	payload := env[i+4 : i+4+pl]
	d := cert.Digest()
	pub, err := hexKey(cert.Body.Key)
	if err != nil {
		return false
	}
	return wire.Verify(pub, wire.LabelAlert, append(append([]byte{}, d[:]...), payload...), env[i+4+pl:])
}
