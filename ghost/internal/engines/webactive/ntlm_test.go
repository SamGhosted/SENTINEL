// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package webactive

import (
	"encoding/base64"
	"encoding/binary"
	"testing"
)

// TestParseType2HostileInput checks the Type-2 decoder never panics and never
// claims a disclosure on malformed, truncated or lying input. The message
// comes from the target and is never trusted.
func TestParseType2HostileInput(t *testing.T) {
	b64 := func(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

	// A header with a security buffer whose offset+length run past the end of
	// the message (and whose offset has the high bit set, which is negative as
	// a signed 32-bit int): must be rejected, not panic.
	lying := make([]byte, 48)
	copy(lying, ntlmSignature)
	binary.LittleEndian.PutUint32(lying[8:], 2)
	binary.LittleEndian.PutUint16(lying[12:], 0xFFFF)     // target name len
	binary.LittleEndian.PutUint16(lying[14:], 0xFFFF)     // maxlen
	binary.LittleEndian.PutUint32(lying[16:], 0xFFFFFFFF) // offset (negative as int32)
	binary.LittleEndian.PutUint32(lying[20:], 0x00800000) // NEGOTIATE_TARGET_INFO
	binary.LittleEndian.PutUint16(lying[40:], 0xFFFF)     // target info len
	binary.LittleEndian.PutUint32(lying[44:], 0x7FFFFFFF) // target info offset

	cases := []string{
		"",                       // empty
		"not-base64!!",           // not base64
		b64([]byte("too short")), // < 48 bytes
		b64(make([]byte, 48)),    // zeroed: wrong signature
		b64(lying),               // lying offsets/lengths
		b64(append([]byte(ntlmSignature), make([]byte, maxNTLMMessage)...)), // over the cap
	}
	for i, c := range cases {
		info := parseType2(c) // must not panic
		if info.Disclosed() {
			t.Fatalf("case %d: malformed input must not be reported as a disclosure: %+v", i, info)
		}
	}
}

// TestParseType2AVPairsTerminates ensures a zero-length AV pair with a
// non-EOL id still terminates the walk (i advances by at least 4 each step).
func TestParseType2AVPairsTerminates(t *testing.T) {
	ti := []byte{0x09, 0x00, 0x00, 0x00} // id 9 (unknown), length 0, no EOL
	var info ntlmInfo
	parseAVPairs(ti, &info) // must return, not loop
	if info.Disclosed() {
		t.Fatalf("an unknown zero-length AV pair discloses nothing: %+v", info)
	}
}
