// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package ldapaudit

import (
	"errors"
	"fmt"
)

// This file implements just enough BER/DER framing (ITU-T X.690, definite
// length only) to build an anonymous LDAP bind and a RootDSE search request
// and to parse the replies (RFC 4511). It is protocol framing — tag/length/
// value and integers — not a cryptographic primitive: nothing here encrypts,
// signs or derives anything, so the project's "no homemade cryptography" rule
// does not apply.

// BER/DER universal tags and the LDAP context/application tags used here.
const (
	tagInteger     = 0x02
	tagOctetString = 0x04
	tagEnumerated  = 0x0a
	tagSequence    = 0x30 // constructed SEQUENCE

	appBindRequest            = 0x60 // [APPLICATION 0] constructed
	appBindResponse           = 0x61 // [APPLICATION 1] constructed
	appSearchRequest          = 0x63 // [APPLICATION 3] constructed
	appSearchResultEntry      = 0x64 // [APPLICATION 4] constructed
	appSearchResultDone       = 0x65 // [APPLICATION 5] constructed
	ctxSimpleAuth        byte = 0x80 // [0] primitive: simple authentication
	ctxPresentFilter     byte = 0x87 // [7] primitive: present filter
)

const maxBERLen = 1 << 20 // 1 MiB: far above any RootDSE reply, bounds a hostile length

// tlv wraps content in a tag and a definite length.
func tlv(tag byte, content []byte) []byte {
	out := []byte{tag}
	out = append(out, encodeLength(len(content))...)
	return append(out, content...)
}

func encodeLength(n int) []byte {
	if n < 0x80 {
		return []byte{byte(n)} // #nosec G115 -- n < 0x80
	}
	var buf []byte
	for n > 0 {
		buf = append([]byte{byte(n & 0xff)}, buf...) // #nosec G115 -- masked to one byte
		n >>= 8
	}
	return append([]byte{0x80 | byte(len(buf))}, buf...) // #nosec G115 -- len(buf) <= 8
}

// encInt encodes a small non-negative integer as a BER INTEGER value (content
// only). LDAP message ids and versions are tiny.
func encInt(tag byte, n int) []byte {
	if n == 0 {
		return tlv(tag, []byte{0x00})
	}
	var buf []byte
	for n > 0 {
		buf = append([]byte{byte(n & 0xff)}, buf...)
		n >>= 8
	}
	if buf[0]&0x80 != 0 { // keep it positive
		buf = append([]byte{0x00}, buf...)
	}
	return tlv(tag, buf)
}

func octet(tag byte, s string) []byte { return tlv(tag, []byte(s)) }

func seq(parts ...[]byte) []byte {
	var content []byte
	for _, p := range parts {
		content = append(content, p...)
	}
	return tlv(tagSequence, content)
}

// berElem is one parsed TLV.
type berElem struct {
	tag     byte
	content []byte
}

// parseTLV reads one TLV from the front of b and returns it with the rest.
func parseTLV(b []byte) (berElem, []byte, error) {
	if len(b) < 2 {
		return berElem{}, nil, errors.New("ldapaudit: truncated BER element")
	}
	tag := b[0]
	b = b[1:]
	first := b[0]
	b = b[1:]
	var length int
	if first < 0x80 {
		length = int(first)
	} else {
		n := int(first & 0x7f)
		if n == 0 || n > 4 || len(b) < n {
			return berElem{}, nil, errors.New("ldapaudit: bad BER length")
		}
		for i := 0; i < n; i++ {
			length = length<<8 | int(b[i])
		}
		b = b[n:]
	}
	if length < 0 || length > maxBERLen || length > len(b) {
		return berElem{}, nil, fmt.Errorf("ldapaudit: BER length %d out of bounds", length)
	}
	return berElem{tag: tag, content: b[:length]}, b[length:], nil
}

// children parses a constructed element's content into its sub-elements,
// bounded in count so a hostile reply cannot force unbounded work.
func children(content []byte) ([]berElem, error) {
	const maxChildren = 1024
	var out []berElem
	for len(content) > 0 {
		e, rest, err := parseTLV(content)
		if err != nil {
			return nil, err
		}
		out = append(out, e)
		content = rest
		if len(out) > maxChildren {
			return nil, errors.New("ldapaudit: too many BER elements")
		}
	}
	return out, nil
}

// asInt reads a BER INTEGER/ENUMERATED content as a non-negative int, bounded.
func asInt(content []byte) (int, bool) {
	if len(content) == 0 || len(content) > 4 || content[0]&0x80 != 0 {
		return 0, false
	}
	n := 0
	for _, c := range content {
		n = n<<8 | int(c)
	}
	return n, true
}
