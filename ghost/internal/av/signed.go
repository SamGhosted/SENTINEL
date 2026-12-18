// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package av

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/SamGhosted/SENTINEL/ghost/internal/pqsig"

	"github.com/SamGhosted/SENTINEL/ghost/internal/audit"
)

// Signed signature packs and response orders (Ed25519, Go standard
// library), on the model of the intelligence packs.

// PackFormat names a signature pack.
const PackFormat = "ghost.av.signatures.v1"

// Pack is a signature update.
type Pack struct {
	Format    string            `json:"format"`
	Version   int64             `json:"version"` // strictly increasing: an older pack is refused
	Issued    string            `json:"issued"`
	Rules     []string          `json:"rules"`  // YARA sources
	Hashes    map[string]string `json:"hashes"` // sha256 -> name (sources whose licence allows it)
	Sources   []string          `json:"sources"`
	KeyID     string            `json:"key_id"`
	Signature string            `json:"signature"`
}

func message(domain string, v any) []byte {
	b, _ := json.Marshal(v)
	return append([]byte(domain), b...)
}

func (p Pack) msg() []byte { c := p; c.Signature = ""; return message("ghost/av/pack/v1\x00", c) }

// SignPack signs a pack, after checking that its rules compile.
func SignPack(p Pack, priv ed25519.PrivateKey) (Pack, error) {
	p.Format = PackFormat
	if _, err := NewScanner(p.Rules, p.Hashes); err != nil {
		return Pack{}, err
	}
	p.KeyID = audit.KeyIDOf(priv.Public().(ed25519.PublicKey))
	p.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(priv, p.msg()))
	return p, nil
}

func verify(keys []ed25519.PublicKey, keyID, sig string, msg []byte) error {
	raw, err := base64.StdEncoding.DecodeString(sig)
	if err != nil {
		return errors.New("av: bad signature encoding")
	}
	for _, k := range keys {
		if audit.KeyIDOf(k) == keyID && pqsig.VerifyAny(k, "ghost.av.v1", msg, raw) {
			return nil
		}
	}
	return errors.New("av: signature not valid for a trusted key")
}

// OpenPack verifies a pack and refuses a version not newer than current.
func OpenPack(raw []byte, keys []ed25519.PublicKey, current int64) (Pack, error) {
	var p Pack
	if err := json.Unmarshal(raw, &p); err != nil || p.Format != PackFormat {
		return Pack{}, errors.New("av: not a signature pack")
	}
	if err := verify(keys, p.KeyID, p.Signature, p.msg()); err != nil {
		return Pack{}, err
	}
	if p.Version <= current {
		return Pack{}, fmt.Errorf("av: pack version %d not newer than %d (replay refused)", p.Version, current)
	}
	if _, err := NewScanner(p.Rules, p.Hashes); err != nil {
		return Pack{}, err
	}
	return p, nil
}

// SignPackHybrid is SignPack with the console's hybrid key.
func SignPackHybrid(p Pack, k *pqsig.PrivateKey) (Pack, error) {
	p.Format = PackFormat
	if _, err := NewScanner(p.Rules, p.Hashes); err != nil {
		return Pack{}, err
	}
	p.KeyID, p.Signature = audit.KeyIDOf(k.Public().Bytes()), ""
	sig, err := k.Sign("ghost.av.v1", p.msg())
	if err != nil {
		return Pack{}, err
	}
	p.Signature = base64.StdEncoding.EncodeToString(sig)
	return p, nil
}
