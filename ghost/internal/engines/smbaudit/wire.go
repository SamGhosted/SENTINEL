// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package smbaudit

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

// This file implements, as far as the pre-authentication negotiation only, the
// framing of SMB over TCP: the Direct TCP transport header (MS-SMB2 §2.1), the
// SMB2 NEGOTIATE request/response (MS-SMB2 §2.2.3, §2.2.4) and the legacy SMB1
// SMB_COM_NEGOTIATE request (MS-CIFS). It is fixed-layout framing with
// little-endian integers at documented offsets; nothing here encrypts, signs,
// derives or verifies anything (CLAUDE.md "no homemade cryptography").

// errProtocol marks a malformed or out-of-bounds message from the peer: an
// observation about the service, not a transport failure.
var errProtocol = errors.New("smbaudit: malformed SMB message")

const (
	// maxMessage bounds one SMB message read into memory. A NEGOTIATE
	// response is well under a kilobyte; this is generous and far below any
	// resource concern.
	maxMessage = 1 << 16

	smb2HeaderLen    = 64
	smb2NegotiateCmd = 0x0000
	// SMB2 NEGOTIATE response SecurityMode flags (MS-SMB2 §2.2.4).
	signingEnabled  = 0x0001
	signingRequired = 0x0002
	// SMB1 SMB_COM_NEGOTIATE command (MS-CIFS).
	smb1NegotiateCmd = 0x72
)

// protocolID prefixes: 0xFE"SMB" for SMB2+, 0xFF"SMB" for SMB1.
var (
	smb2ProtocolID = []byte{0xFE, 'S', 'M', 'B'}
	smb1ProtocolID = []byte{0xFF, 'S', 'M', 'B'}
)

// offeredDialects are the SMB2 dialect revisions the engine advertises, low to
// high. SMB 3.1.1 (0x0311) is deliberately left out: it requires negotiate
// contexts in the request, which this read-only engine does not build.
var offeredDialects = []uint16{0x0202, 0x0210, 0x0300, 0x0302}

// dialectName maps an SMB2 dialect revision to its human name.
func dialectName(rev uint16) string {
	switch rev {
	case 0x0202:
		return "2.0.2"
	case 0x0210:
		return "2.1"
	case 0x0300:
		return "3.0"
	case 0x0302:
		return "3.0.2"
	case 0x0311:
		return "3.1.1"
	case 0x02FF:
		return "wildcard"
	default:
		return fmt.Sprintf("0x%04x", rev)
	}
}

// writeDirectTCP frames one SMB message with the Direct TCP transport header
// (MS-SMB2 §2.1): one zero byte, then a 24-bit big-endian length.
func writeDirectTCP(w io.Writer, msg []byte) error {
	if len(msg) > 0xFFFFFF {
		return fmt.Errorf("%w: outgoing message too large", errProtocol)
	}
	hdr := []byte{0, byte(len(msg) >> 16), byte(len(msg) >> 8), byte(len(msg))} // #nosec G115 -- len(msg) bounded to 24 bits just above
	if _, err := w.Write(hdr); err != nil {
		return err
	}
	_, err := w.Write(msg)
	return err
}

// readDirectTCP reads one Direct TCP framed SMB message. The length is bounded
// before any allocation, so a hostile or broken peer cannot force an unbounded
// read.
func readDirectTCP(r io.Reader) ([]byte, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	n := int(hdr[1])<<16 | int(hdr[2])<<8 | int(hdr[3])
	if n < 1 || n > maxMessage {
		return nil, fmt.Errorf("%w: message length %d out of bounds", errProtocol, n)
	}
	msg := make([]byte, n)
	if _, err := io.ReadFull(r, msg); err != nil {
		return nil, err
	}
	return msg, nil
}

// smb2NegotiateRequest builds an SMB2 NEGOTIATE request (header + body,
// MS-SMB2 §2.2.1 and §2.2.3) offering offeredDialects. The ClientGuid is left
// zero: it is informational to the server and the engine never completes the
// negotiation.
func smb2NegotiateRequest() []byte {
	msg := make([]byte, smb2HeaderLen)
	copy(msg[0:4], smb2ProtocolID)
	binary.LittleEndian.PutUint16(msg[4:6], 64) // header StructureSize
	binary.LittleEndian.PutUint16(msg[12:14], smb2NegotiateCmd)
	binary.LittleEndian.PutUint64(msg[24:32], 0) // MessageId 0, first message

	body := make([]byte, 36+2*len(offeredDialects))
	binary.LittleEndian.PutUint16(body[0:2], 36)                           // NEGOTIATE StructureSize (fixed part)
	binary.LittleEndian.PutUint16(body[2:4], uint16(len(offeredDialects))) // #nosec G115 -- offeredDialects is a fixed, small slice
	binary.LittleEndian.PutUint16(body[4:6], signingEnabled)               // client SecurityMode
	// body[6:8] Reserved, body[8:12] Capabilities, body[12:28] ClientGuid,
	// body[28:36] ClientStartTime: all zero.
	for i, d := range offeredDialects {
		binary.LittleEndian.PutUint16(body[36+2*i:], d)
	}
	return append(msg, body...)
}

// smb2Negotiate is what one SMB2 NEGOTIATE response told us.
type smb2Negotiate struct {
	Dialect         uint16
	SigningEnabled  bool
	SigningRequired bool
}

// parseSMB2Negotiate reads an SMB2 NEGOTIATE response (MS-SMB2 §2.2.4) and
// returns its dialect and signing policy. It validates the protocol id, that
// the command is NEGOTIATE and that the response body carries the fixed
// StructureSize of 65; it reads only fields at documented offsets.
func parseSMB2Negotiate(msg []byte) (smb2Negotiate, error) {
	if len(msg) < smb2HeaderLen+6 {
		return smb2Negotiate{}, fmt.Errorf("%w: SMB2 response too short", errProtocol)
	}
	if string(msg[0:4]) != string(smb2ProtocolID) {
		return smb2Negotiate{}, fmt.Errorf("%w: not an SMB2 message", errProtocol)
	}
	if binary.LittleEndian.Uint16(msg[12:14]) != smb2NegotiateCmd {
		return smb2Negotiate{}, fmt.Errorf("%w: not a NEGOTIATE response", errProtocol)
	}
	body := msg[smb2HeaderLen:]
	if binary.LittleEndian.Uint16(body[0:2]) != 65 {
		return smb2Negotiate{}, fmt.Errorf("%w: unexpected NEGOTIATE response structure size", errProtocol)
	}
	mode := binary.LittleEndian.Uint16(body[2:4])
	return smb2Negotiate{
		Dialect:         binary.LittleEndian.Uint16(body[4:6]),
		SigningEnabled:  mode&signingEnabled != 0,
		SigningRequired: mode&signingRequired != 0,
	}, nil
}

// smb1NegotiateRequest builds a legacy SMB1 SMB_COM_NEGOTIATE request offering
// the "NT LM 0.12" dialect (MS-CIFS §2.2.4.5). Its only purpose is to learn
// whether the server still answers SMBv1 at all.
func smb1NegotiateRequest() []byte {
	hdr := make([]byte, 32)
	copy(hdr[0:4], smb1ProtocolID)
	hdr[4] = smb1NegotiateCmd
	hdr[9] = 0x18  // Flags: CASE INSENSITIVE | CANONICALIZED PATHS
	hdr[10] = 0x53 // Flags2 low byte  (0xC853: LONG_NAMES|EAS|NT_STATUS|UNICODE…)
	hdr[11] = 0xC8 // Flags2 high byte
	dialects := append([]byte{0x02}, []byte("NT LM 0.12\x00")...)
	body := make([]byte, 0, 3+len(dialects))
	body = append(body, 0x00)                                            // WordCount
	body = binary.LittleEndian.AppendUint16(body, uint16(len(dialects))) // #nosec G115 -- dialects is a fixed, small buffer
	body = append(body, dialects...)
	return append(hdr, body...)
}

// isSMB1NegotiateResponse reports whether msg is a legacy SMBv1
// SMB_COM_NEGOTIATE response: the SMB1 protocol id with the NEGOTIATE command.
// A server that answers this has SMBv1 reachable. A server that instead
// replied with an SMB2 message (0xFE"SMB") does not: SMBv1 is not claimed.
func isSMB1NegotiateResponse(msg []byte) bool {
	return len(msg) >= 5 && string(msg[0:4]) == string(smb1ProtocolID) && msg[4] == smb1NegotiateCmd
}
