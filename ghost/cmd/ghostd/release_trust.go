// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/SamGhosted/SENTINEL/ghost/internal/threatintel"
)

// releaseTrust is the release trust file (ghost/deploy/release-trust.json):
// the keys allowed to sign a release and what has been revoked since. It
// is distributed out of band, with GHOST itself, never with a release: a
// release can neither name its own key nor lift its own revocation.
//
//	{"keys": [{"key_id": "...", "public_key": "base64"}],
//	 "revoked": {"keys": ["key id"],
//	             "releases": [{"sums_sha256": "hex", "version": "v0.1.0", "reason": "..."}],
//	             "files": [{"sha256": "hex", "name": "...", "reason": "..."}]}}
type releaseTrust struct {
	keys    threatintel.Trusted
	revoked releaseRevocations
}

type releaseRevocations struct {
	Keys     []string `json:"keys,omitempty"`
	Releases []struct {
		SumsSHA256 string `json:"sums_sha256"`
		Version    string `json:"version,omitempty"`
		Reason     string `json:"reason"`
	} `json:"releases,omitempty"`
	Files []struct {
		SHA256 string `json:"sha256"`
		Name   string `json:"name,omitempty"`
		Reason string `json:"reason"`
	} `json:"files,omitempty"`
}

func readReleaseTrust(path string) (releaseTrust, error) {
	if path == "" {
		return releaseTrust{}, errors.New("-trust is required: a release is only installed once its signature verifies")
	}
	raw, err := os.ReadFile(path) // #nosec G304 -- file named by the operator on the command line or in the configuration
	if err != nil {
		return releaseTrust{}, err
	}
	var f struct {
		Keys    json.RawMessage    `json:"keys"`
		Revoked releaseRevocations `json:"revoked"`
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&f); err != nil {
		return releaseTrust{}, fmt.Errorf("release trust file: %w", err)
	}
	if len(f.Keys) == 0 {
		f.Keys = json.RawMessage("[]")
	}
	keysOnly, _ := json.Marshal(map[string]json.RawMessage{"keys": f.Keys})
	keys, err := threatintel.ParseTrusted(keysOnly)
	if err != nil {
		return releaseTrust{}, err
	}
	for _, r := range f.Revoked.Releases {
		if !isHex64(r.SumsSHA256) || strings.TrimSpace(r.Reason) == "" {
			return releaseTrust{}, errors.New("release trust file: a revoked release needs sums_sha256 (64 hex) and a reason")
		}
	}
	for _, r := range f.Revoked.Files {
		if !isHex64(r.SHA256) || strings.TrimSpace(r.Reason) == "" {
			return releaseTrust{}, errors.New("release trust file: a revoked file needs sha256 (64 hex) and a reason")
		}
	}
	// A revoked key is no longer trusted, whatever the keys list says.
	for _, id := range f.Revoked.Keys {
		delete(keys, id)
	}
	return releaseTrust{keys: keys, revoked: f.Revoked}, nil
}

func isHex64(s string) bool {
	if len(s) != 64 {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

// checkRevoked refuses a revoked release (its checksum list) or a revoked
// file listed in it; the reason is shown so the operator knows what to do.
func (t releaseTrust) checkRevoked(sums []byte, listed map[string]string) error {
	d := sha256.Sum256(sums)
	digest := hex.EncodeToString(d[:])
	for _, r := range t.revoked.Releases {
		if strings.EqualFold(r.SumsSHA256, digest) {
			v := r.Version
			if v == "" {
				v = digest[:12]
			}
			return fmt.Errorf("release %s is revoked: %s: do not install", v, r.Reason)
		}
	}
	for name, sum := range listed {
		for _, r := range t.revoked.Files {
			if strings.EqualFold(r.SHA256, sum) {
				return fmt.Errorf("%s is revoked: %s: do not install", name, r.Reason)
			}
		}
	}
	return nil
}

func (t releaseTrust) keyRevoked(id string) bool {
	for _, k := range t.revoked.Keys {
		if k == id {
			return true
		}
	}
	return false
}
