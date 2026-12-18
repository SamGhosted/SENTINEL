// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package netinv

import (
	"errors"
	"fmt"
)

// Minimal BER framing (ITU-T X.690, definite length) shared by inventory
// engines whose protocol is ASN.1-based (SNMP). Protocol framing only — tag,
// length, value, small integers — not a cryptographic primitive.

// MaxBERLen bounds any length read from a peer.
const MaxBERLen = 1 << 20

// BERElem is one parsed tag-length-value element.
type BERElem struct {
	Tag     byte
	Content []byte
}

// BERTLV wraps content in a tag and a definite length.
func BERTLV(tag byte, content []byte) []byte {
	out := []byte{tag}
	n := len(content)
	if n < 0x80 {
		out = append(out, byte(n)) // #nosec G115 -- n < 0x80
	} else {
		var buf []byte
		for n > 0 {
			buf = append([]byte{byte(n & 0xff)}, buf...) // #nosec G115 -- masked to one byte
			n >>= 8
		}
		out = append(out, 0x80|byte(len(buf))) // #nosec G115 -- len(buf) <= 8
		out = append(out, buf...)
	}
	return append(out, content...)
}

// BERInt encodes a non-negative integer under tag.
func BERInt(tag byte, n int) []byte {
	if n <= 0 {
		return BERTLV(tag, []byte{0x00})
	}
	var buf []byte
	for n > 0 {
		buf = append([]byte{byte(n & 0xff)}, buf...) // #nosec G115 -- masked to one byte
		n >>= 8
	}
	if buf[0]&0x80 != 0 {
		buf = append([]byte{0x00}, buf...)
	}
	return BERTLV(tag, buf)
}

// BERParse reads one element from the front of b and returns it with the rest.
func BERParse(b []byte) (BERElem, []byte, error) {
	if len(b) < 2 {
		return BERElem{}, nil, errors.New("truncated BER element")
	}
	tag, first := b[0], b[1]
	b = b[2:]
	length := int(first)
	if first >= 0x80 {
		n := int(first & 0x7f)
		if n == 0 || n > 4 || len(b) < n {
			return BERElem{}, nil, errors.New("bad BER length")
		}
		length = 0
		for i := 0; i < n; i++ {
			length = length<<8 | int(b[i])
		}
		b = b[n:]
	}
	if length < 0 || length > MaxBERLen || length > len(b) {
		return BERElem{}, nil, fmt.Errorf("BER length %d out of bounds", length)
	}
	return BERElem{Tag: tag, Content: b[:length]}, b[length:], nil
}

// BERChildren parses a constructed element's content, bounded in count.
func BERChildren(content []byte) ([]BERElem, error) {
	const maxChildren = 1024
	var out []BERElem
	for len(content) > 0 {
		e, rest, err := BERParse(content)
		if err != nil {
			return nil, err
		}
		out = append(out, e)
		content = rest
		if len(out) > maxChildren {
			return nil, errors.New("too many BER elements")
		}
	}
	return out, nil
}

// BERAsInt reads an INTEGER content as a non-negative int (at most 4 bytes).
func BERAsInt(content []byte) (int, bool) {
	if len(content) == 0 || len(content) > 5 || content[0]&0x80 != 0 {
		return 0, false
	}
	if len(content) == 5 && content[0] != 0 {
		return 0, false
	}
	n := 0
	for _, c := range content {
		n = n<<8 | int(c)
	}
	return n, true
}
