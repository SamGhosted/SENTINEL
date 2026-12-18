// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package ctl

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/SamGhosted/SENTINEL/ghost/internal/pqsig"
	"path/filepath"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/app"
	"github.com/SamGhosted/SENTINEL/ghost/internal/mandate"
	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
)

// DecodeMandate reads a mandate from JSON (the field names of model.Mandate).
func DecodeMandate(b []byte) (model.Mandate, error) {
	var m model.Mandate
	if err := strictDecode(b, &m); err != nil {
		return model.Mandate{}, fmt.Errorf("mandate: %w", err)
	}
	return m, nil
}

// SignMandate signs m with the development signatory key keyID, kept under
// dataDir/signers/ (created on first use, mode 0600, never overwritten, kept
// out of Git by app.LoadOrCreateKey), registers its public key for the
// organisation of m in dataDir/signers.json, and returns m with the signature
// appended. The private key is never returned or printed.
//
// This is a development convenience: it lets one machine play the client
// signatory. In production the client signs with a key GHOST never holds.
func SignMandate(dataDir string, m model.Mandate, signer, keyID string, now time.Time) (model.Mandate, error) {
	if !ValidID(keyID) {
		return model.Mandate{}, errors.New("ctl: key ID must be letters, digits, '.', '_' or '-' (at most 64)")
	}
	if signer == "" {
		return model.Mandate{}, errors.New("ctl: a signer name is required")
	}
	if m.OrgID == "" || m.ID == "" {
		return model.Mandate{}, errors.New("ctl: the mandate needs an ID and an organisation")
	}
	keyPath := filepath.Join(dataDir, SignerDir, keyID+".key")
	priv, _, err := app.LoadOrCreateKey(keyPath)
	if err != nil {
		return model.Mandate{}, err
	}
	keys, err := OpenSigners(filepath.Join(dataDir, SignersFile))
	if err != nil {
		return model.Mandate{}, err
	}
	pub, ok := priv.Public().(ed25519.PublicKey)
	if !ok {
		return model.Mandate{}, errors.New("ctl: unexpected key type")
	}
	// Post-quantum by default: a new key ID is registered with the hybrid
	// key derived from the stored key; a key ID registered earlier with its
	// classical key keeps signing classically until it is rotated.
	hk, err := pqsig.FromEd25519(priv, "ghost.mandate.mldsa65.v1")
	if err != nil {
		return model.Mandate{}, err
	}
	hybrid := true
	if err := keys.Add(m.OrgID, signer, keyID, ed25519.PublicKey(hk.Public().Bytes())); err != nil {
		if keys.Add(m.OrgID, signer, keyID, pub) != nil {
			return model.Mandate{}, err
		}
		hybrid = false
	}
	m = mandate.Clone(m)
	m.Signatories = nil
	m.Suspended = false
	var sig model.Signature
	if hybrid {
		sig, err = mandate.SignHybrid(m, signer, keyID, hk, now)
	} else {
		sig, err = mandate.Sign(m, signer, keyID, priv, now)
	}
	if err != nil {
		return model.Mandate{}, err
	}
	m.Signatories = []model.Signature{sig}
	return m, nil
}

// EncodeMandate is the JSON form SignMandate's output is saved in.
func EncodeMandate(m model.Mandate) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetIndent("", "  ")
	if err := enc.Encode(m); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
