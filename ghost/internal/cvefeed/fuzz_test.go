// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package cvefeed

import "testing"

// FuzzDecodeOSV feeds arbitrary bytes to decodeOSV, the entry point for
// data this component fetches over the network and must never trust (D40:
// the engine that correlates it stays offline, but this updater does not).
// The only property is that it never panics; a successful decode is then
// run through normalizeOSV, which must not panic either.
func FuzzDecodeOSV(f *testing.F) {
	f.Add([]byte(osvOpenSSL))
	f.Add([]byte(`{"vulns":[]}`))
	f.Add([]byte(""))
	f.Add([]byte("not json"))
	f.Fuzz(func(t *testing.T, raw []byte) {
		doc, err := decodeOSV(raw)
		if err != nil {
			return
		}
		_ = normalizeOSV(doc)
	})
}

// FuzzPackagesFromHostaudit feeds arbitrary bytes to the host-audit package
// extraction used to seed an OSV refresh (ghostd cve update -from). The only
// property is that it never panics.
func FuzzPackagesFromHostaudit(f *testing.F) {
	f.Add([]byte(`{"format":"ghost.hostaudit.v1","packages":[{"manager":"dpkg","name":"openssl","version":"3.0.2"}]}`))
	f.Add([]byte(`{"format":"wrong"}`))
	f.Add([]byte(""))
	f.Fuzz(func(t *testing.T, raw []byte) {
		_, _ = PackagesFromHostaudit(raw)
	})
}
