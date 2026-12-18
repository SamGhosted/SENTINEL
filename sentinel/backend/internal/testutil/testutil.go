// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

// Package testutil builds throwaway issuer certificates for tests. Keys are
// generated at runtime; the root signature bytes are zero (the backend never
// verifies the root signature: phones do).
package testutil

import (
	"crypto/ed25519"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"

	"github.com/SamGhosted/SENTINEL/sentinel/backend/internal/alert"
)

// France is a bounding box around metropolitan France.
var France = alert.BBox{MinLat: 41.0, MinLon: -5.5, MaxLat: 51.5, MaxLon: 10.0}

// Cert returns an issuer key and an encoded certificate for it.
func Cert(country string, zones []alert.BBox, notBefore, notAfter uint64) (ed25519.PrivateKey, *alert.Cert) {
	_, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		panic(err)
	}
	body := alert.CertBody{
		Serial: 1, IssuerID: country + "/test", Country: country,
		Categories: []string{"Met", "Geo"}, Zones: zones, Geocodes: []string{country},
		Key:       hex.EncodeToString(priv.Public().(ed25519.PublicKey)),
		NotBefore: notBefore, NotAfter: notAfter,
	}
	b, _ := json.Marshal(body)
	raw := []byte("SIC1")
	raw = binary.BigEndian.AppendUint16(raw, uint16(len(b)))
	raw = append(raw, b...)
	raw = append(raw, make([]byte, 32+64+3309)...)
	c, err := alert.ParseCert(raw)
	if err != nil {
		panic(err)
	}
	return priv, c
}
