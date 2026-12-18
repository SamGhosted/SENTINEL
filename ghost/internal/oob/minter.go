// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package oob

import (
	"errors"
	"strings"
	"time"
)

// WitnessSource mints witness hosts under one instance collector domain,
// backed by a Registry. It satisfies the structural minter an engine needs
// (e.g. webactive.WitnessMinter) without the engine importing this package.
type WitnessSource struct {
	Reg    *Registry
	Domain string        // the instance collector domain, e.g. "oob.instance.example"
	TTL    time.Duration // witness lifetime; defaults to defaultWitnessTTL
}

const defaultWitnessTTL = time.Hour

// MintWitness mints a correlation token bound to mandate and request and
// returns the witness host "<token>.<domain>".
func (s *WitnessSource) MintWitness(mandateID, requestID string) (string, error) {
	if s == nil || s.Reg == nil {
		return "", errors.New("oob: no registry to mint from")
	}
	domain := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(s.Domain), "."))
	if domain == "" {
		return "", errors.New("oob: no collector domain configured")
	}
	ttl := s.TTL
	if ttl <= 0 {
		ttl = defaultWitnessTTL
	}
	tok, err := s.Reg.Mint(mandateID, requestID, ttl)
	if err != nil {
		return "", err
	}
	return tok + "." + domain, nil
}
