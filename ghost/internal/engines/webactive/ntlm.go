// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package webactive

import (
	"encoding/base64"
	"encoding/binary"
	"unicode/utf16"
)

// NTLM information disclosure over HTTP: an endpoint that offers NTLM
// authentication answers an unauthenticated Type-1 negotiate token with a
// Type-2 challenge that, on Windows, leaks internal names (NetBIOS and DNS
// domain and computer). The engine sends a fixed, credential-less Type-1 and
// reads the Type-2 the server volunteers in WWW-Authenticate. Nothing is
// authenticated: a Type-1 carries no credential, and the engine never sends a
// Type-3. This file is pure encoding/decoding, bounded and side-effect-free.

const ntlmSignature = "NTLMSSP\x00"

// type1Token is the fixed, credential-less NTLM Type-1 negotiate message,
// base64-encoded. Fixed, not random, so the same check gives the same
// evidence (§13). Flags: Unicode | OEM | RequestTarget | NTLM | AlwaysSign.
func type1Token() string {
	const (
		flagUnicode       = 0x00000001
		flagOEM           = 0x00000002
		flagRequestTarget = 0x00000004
		flagNTLM          = 0x00000200
		flagAlwaysSign    = 0x00008000
	)
	msg := make([]byte, 32)
	copy(msg, ntlmSignature)
	binary.LittleEndian.PutUint32(msg[8:], 1) // message type 1
	binary.LittleEndian.PutUint32(msg[12:], flagUnicode|flagOEM|flagRequestTarget|flagNTLM|flagAlwaysSign)
	// msg[16:24] domain security buffer, msg[24:32] workstation: all zero
	// (no supplied domain or workstation), which is valid for a Type-1.
	return base64.StdEncoding.EncodeToString(msg)
}

// ntlmInfo is what a Type-2 challenge disclosed. OK is false when the input is
// not a parsable Type-2 message.
type ntlmInfo struct {
	OK              bool
	TargetName      string
	NetBIOSDomain   string
	NetBIOSComputer string
	DNSDomain       string
	DNSComputer     string
	DNSForest       string
}

// Disclosed reports whether the Type-2 leaked any internal name.
func (n ntlmInfo) Disclosed() bool {
	return n.TargetName != "" || n.NetBIOSDomain != "" || n.NetBIOSComputer != "" ||
		n.DNSDomain != "" || n.DNSComputer != "" || n.DNSForest != ""
}

const maxNTLMMessage = 4 << 10 // a Type-2 challenge is small; cap hostile input

// parseType2 decodes a base64 NTLM Type-2 message and extracts the target
// name and the AV pairs (internal names). Every offset and length is checked
// against the message bounds: the message comes from the target and is never
// trusted. On any inconsistency it returns ntlmInfo{OK:false}.
func parseType2(b64 string) ntlmInfo {
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil || len(raw) > maxNTLMMessage || len(raw) < 48 {
		return ntlmInfo{}
	}
	if string(raw[0:8]) != ntlmSignature || binary.LittleEndian.Uint32(raw[8:12]) != 2 {
		return ntlmInfo{}
	}
	info := ntlmInfo{OK: true}
	// Target name security buffer at offset 12 (len, maxlen, offset).
	if name, ok := readSecBuf(raw, 12); ok {
		info.TargetName = oneLine(decodeUTF16LE(name))
	}
	// Target info security buffer at offset 40, present when the flags set
	// NEGOTIATE_TARGET_INFO (0x00800000).
	flags := binary.LittleEndian.Uint32(raw[20:24])
	if flags&0x00800000 != 0 {
		if ti, ok := readSecBuf(raw, 40); ok {
			parseAVPairs(ti, &info)
		}
	}
	return info
}

// readSecBuf reads an 8-byte NTLM security buffer at off (len, maxlen,
// offset) and returns the bytes it points to, checked against the message.
func readSecBuf(raw []byte, off int) ([]byte, bool) {
	if off+8 > len(raw) {
		return nil, false
	}
	// uint64 throughout: on a 32-bit platform int(uint32) could be negative
	// and slip past a signed bounds check, panicking at raw[ptr:ptr+n].
	n := uint64(binary.LittleEndian.Uint16(raw[off : off+2]))
	ptr := uint64(binary.LittleEndian.Uint32(raw[off+4 : off+8]))
	if n == 0 || ptr+n > uint64(len(raw)) {
		return nil, false
	}
	return raw[ptr : ptr+n], true
}

// parseAVPairs walks the AV-pair list (2-byte id, 2-byte length, value) and
// fills the internal names, bounded by the slice.
func parseAVPairs(ti []byte, info *ntlmInfo) {
	for i := 0; i+4 <= len(ti); {
		id := binary.LittleEndian.Uint16(ti[i : i+2])
		l := int(binary.LittleEndian.Uint16(ti[i+2 : i+4]))
		i += 4
		if id == 0 { // MsvAvEOL
			return
		}
		if i+l > len(ti) {
			return
		}
		val := oneLine(decodeUTF16LE(ti[i : i+l]))
		switch id {
		case 1:
			info.NetBIOSComputer = val
		case 2:
			info.NetBIOSDomain = val
		case 3:
			info.DNSComputer = val
		case 4:
			info.DNSDomain = val
		case 5:
			info.DNSForest = val
		}
		i += l
	}
}

// decodeUTF16LE decodes a little-endian UTF-16 byte slice to a string.
func decodeUTF16LE(b []byte) string {
	if len(b) < 2 {
		return ""
	}
	u := make([]uint16, 0, len(b)/2)
	for i := 0; i+1 < len(b); i += 2 {
		u = append(u, binary.LittleEndian.Uint16(b[i:i+2]))
	}
	return string(utf16.Decode(u))
}
