// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package sshaudit

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strings"
)

// This file implements the plain-text framing of the SSH transport protocol
// (RFC 4253 §4.2 identification strings, §6 binary packet protocol, §7.1
// SSH_MSG_KEXINIT) exactly as far as the key-exchange negotiation message:
// no cipher, no MAC, no key derivation, no signature. It is protocol framing
// (length prefixes, name-lists), not a cryptographic primitive, so it is not
// covered by the project's "no homemade cryptography" rule (CLAUDE.md):
// nothing here encrypts, signs, derives or verifies anything. Random bytes
// (the cookie, the padding) come from crypto/rand, the standard library.

const (
	msgKexInit = 20

	maxIdentLineLen = 255     // RFC 4253 §4.2
	maxIdentLines   = 20      // bound on lines preceding the version string
	maxPacketLen    = 1 << 16 // 64 KiB: generous for a KEXINIT, far below any real one
	minPaddingLen   = 4
	blockSize       = 8 // before any cipher is negotiated (RFC 4253 §6)
)

// errProtocol marks a malformed or out-of-bounds message from the peer: an
// observation about the service (not fatal to the run), distinct from a
// transport error.
var errProtocol = errors.New("sshaudit: malformed SSH message")

// readIdentification reads lines until one starts with "SSH-" (the version
// string) or the bounds are reached. Lines before it, which RFC 4253 allows
// a server to send, are discarded unread by the caller. The returned line
// has its trailing CR/LF stripped.
func readIdentification(r io.Reader) (string, error) {
	br := &lineReader{r: r}
	for i := 0; i < maxIdentLines; i++ {
		line, err := br.readLine()
		if err != nil {
			return "", err
		}
		if strings.HasPrefix(line, "SSH-") {
			return line, nil
		}
	}
	return "", fmt.Errorf("%w: no SSH identification line in the first %d lines", errProtocol, maxIdentLines)
}

// lineReader reads CR?LF-terminated lines one byte at a time (the
// identification exchange is a handful of short lines; a bufio.Reader would
// over-read into what must then be handled as the first binary packet, which
// this engine does not attempt to un-read).
type lineReader struct{ r io.Reader }

func (l *lineReader) readLine() (string, error) {
	var buf []byte
	one := make([]byte, 1)
	for len(buf) < maxIdentLineLen+2 {
		if _, err := io.ReadFull(l.r, one); err != nil {
			return "", err
		}
		if one[0] == '\n' {
			return strings.TrimSuffix(string(buf), "\r"), nil
		}
		buf = append(buf, one[0])
	}
	return "", fmt.Errorf("%w: identification line longer than %d bytes", errProtocol, maxIdentLineLen)
}

// writeIdentification sends the engine's own version string, as RFC 4253
// §4.2 requires before anything else.
func writeIdentification(w io.Writer) error {
	_, err := w.Write([]byte(clientIdent + "\r\n"))
	return err
}

// clientIdent is this engine's own identification string: a real SSH
// version, since the protocol requires one, naming itself honestly.
const clientIdent = "SSH-2.0-GHOST_sshaudit"

// clientKexInit is the engine's own key-exchange proposal: a plausible,
// modern set. Its content never matters to what the engine learns (the
// negotiation is never completed; only the service's own reply is read).
var clientKexInit = kexInit{
	KexAlgorithms:                       []string{"curve25519-sha256", "diffie-hellman-group14-sha256"},
	ServerHostKeyAlgorithms:             []string{"rsa-sha2-256", "ssh-ed25519"},
	EncryptionAlgorithmsClientToServer:  []string{"aes128-ctr", "aes256-gcm@openssh.com"},
	EncryptionAlgorithmsServerToClient:  []string{"aes128-ctr", "aes256-gcm@openssh.com"},
	MacAlgorithmsClientToServer:         []string{"hmac-sha2-256"},
	MacAlgorithmsServerToClient:         []string{"hmac-sha2-256"},
	CompressionAlgorithmsClientToServer: []string{"none"},
	CompressionAlgorithmsServerToClient: []string{"none"},
}

// kexInit is SSH_MSG_KEXINIT's payload (RFC 4253 §7.1), minus the leading
// message number and cookie (handled separately, since the cookie must be
// freshly random on every send and is not inventoried on receipt).
type kexInit struct {
	KexAlgorithms                       []string
	ServerHostKeyAlgorithms             []string
	EncryptionAlgorithmsClientToServer  []string
	EncryptionAlgorithmsServerToClient  []string
	MacAlgorithmsClientToServer         []string
	MacAlgorithmsServerToClient         []string
	CompressionAlgorithmsClientToServer []string
	CompressionAlgorithmsServerToClient []string
	LanguagesClientToServer             []string
	LanguagesServerToClient             []string
	FirstKexPacketFollows               bool
}

// writeKexInit builds and sends one SSH_MSG_KEXINIT packet, framed as a
// binary packet with no cipher and no MAC (RFC 4253 §6): still in effect
// here, since no algorithm has been agreed and never will be.
func writeKexInit(w io.Writer, k kexInit) error {
	payload := make([]byte, 0, 256)
	payload = append(payload, msgKexInit)
	cookie := make([]byte, 16)
	if _, err := rand.Read(cookie); err != nil {
		return err
	}
	payload = append(payload, cookie...)
	for _, nl := range [][]string{
		k.KexAlgorithms, k.ServerHostKeyAlgorithms,
		k.EncryptionAlgorithmsClientToServer, k.EncryptionAlgorithmsServerToClient,
		k.MacAlgorithmsClientToServer, k.MacAlgorithmsServerToClient,
		k.CompressionAlgorithmsClientToServer, k.CompressionAlgorithmsServerToClient,
		k.LanguagesClientToServer, k.LanguagesServerToClient,
	} {
		payload = putNameList(payload, nl)
	}
	payload = append(payload, boolByte(k.FirstKexPacketFollows))
	payload = binary.BigEndian.AppendUint32(payload, 0) // reserved
	return writePacket(w, payload)
}

// readKexInit reads one binary packet and parses it as SSH_MSG_KEXINIT. Any
// other message type, or a malformed payload, is errProtocol: an
// observation about the service, not a transport failure.
func readKexInit(r io.Reader) (kexInit, error) {
	payload, err := readPacket(r)
	if err != nil {
		return kexInit{}, err
	}
	if len(payload) < 1+16 || payload[0] != msgKexInit {
		return kexInit{}, fmt.Errorf("%w: expected SSH_MSG_KEXINIT (20), got message %v", errProtocol, firstByte(payload))
	}
	rest := payload[1+16:] // skip message number and cookie
	var k kexInit
	lists := make([][]string, 10)
	for i := range lists {
		nl, tail, err := getNameList(rest)
		if err != nil {
			return kexInit{}, err
		}
		lists[i], rest = nl, tail
	}
	k.KexAlgorithms, k.ServerHostKeyAlgorithms = lists[0], lists[1]
	k.EncryptionAlgorithmsClientToServer, k.EncryptionAlgorithmsServerToClient = lists[2], lists[3]
	k.MacAlgorithmsClientToServer, k.MacAlgorithmsServerToClient = lists[4], lists[5]
	k.CompressionAlgorithmsClientToServer, k.CompressionAlgorithmsServerToClient = lists[6], lists[7]
	k.LanguagesClientToServer, k.LanguagesServerToClient = lists[8], lists[9]
	if len(rest) >= 1 {
		k.FirstKexPacketFollows = rest[0] != 0
	}
	return k, nil
}

func firstByte(b []byte) any {
	if len(b) == 0 {
		return "(empty)"
	}
	return b[0]
}

// writePacket frames payload as one SSH binary packet with no cipher and no
// MAC (RFC 4253 §6): uint32 packet_length, byte padding_length, payload,
// random padding. packet_length does not count itself.
func writePacket(w io.Writer, payload []byte) error {
	// 1 (padding_length byte) + payload + padding must be a multiple of
	// blockSize, with at least minPaddingLen bytes of padding.
	padLen := blockSize - (1+len(payload))%blockSize
	if padLen < minPaddingLen {
		padLen += blockSize
	}
	packetLen := 1 + len(payload) + padLen
	if packetLen > maxPacketLen {
		return fmt.Errorf("%w: outgoing packet too large", errProtocol)
	}
	pad := make([]byte, padLen)
	if _, err := rand.Read(pad); err != nil {
		return err
	}
	out := make([]byte, 0, 4+packetLen)
	out = binary.BigEndian.AppendUint32(out, uint32(packetLen)) // #nosec G115 -- bounded by maxPacketLen above
	out = append(out, byte(padLen))
	out = append(out, payload...)
	out = append(out, pad...)
	_, err := w.Write(out)
	return err
}

// readPacket reads one SSH binary packet with no cipher and no MAC, and
// returns its payload (padding stripped). packet_length is bounded before
// any allocation, so a hostile or broken peer cannot force an unbounded read.
func readPacket(r io.Reader) ([]byte, error) {
	var lenBuf [4]byte
	if _, err := io.ReadFull(r, lenBuf[:]); err != nil {
		return nil, err
	}
	packetLen := binary.BigEndian.Uint32(lenBuf[:])
	if packetLen < 1+minPaddingLen || packetLen > maxPacketLen {
		return nil, fmt.Errorf("%w: packet length %d out of bounds", errProtocol, packetLen)
	}
	body := make([]byte, packetLen)
	if _, err := io.ReadFull(r, body); err != nil {
		return nil, err
	}
	padLen := int(body[0])
	if padLen < minPaddingLen || 1+padLen > len(body) {
		return nil, fmt.Errorf("%w: invalid padding length %d", errProtocol, padLen)
	}
	return body[1 : len(body)-padLen], nil
}

// putNameList appends an SSH name-list (uint32 length, then a
// comma-separated ASCII string) to dst.
func putNameList(dst []byte, names []string) []byte {
	s := strings.Join(names, ",")
	dst = binary.BigEndian.AppendUint32(dst, uint32(len(s))) // #nosec G115 -- names are a handful of short algorithm identifiers
	return append(dst, s...)
}

// maxNameListBytes bounds one name-list: real algorithm lists are a few
// hundred bytes at most.
const maxNameListBytes = 8 << 10

// getNameList reads one SSH name-list from the front of b and returns the
// parsed names and the remaining bytes. An empty entry (two consecutive
// commas, or a leading/trailing comma) is dropped, not reported as a name.
func getNameList(b []byte) ([]string, []byte, error) {
	if len(b) < 4 {
		return nil, nil, fmt.Errorf("%w: truncated name-list", errProtocol)
	}
	n := binary.BigEndian.Uint32(b[:4])
	if n > maxNameListBytes || uint64(4+n) > uint64(len(b)) {
		return nil, nil, fmt.Errorf("%w: name-list length %d out of bounds", errProtocol, n)
	}
	s := string(b[4 : 4+n])
	rest := b[4+n:]
	if s == "" {
		return nil, rest, nil
	}
	var out []string
	for _, name := range strings.Split(s, ",") {
		if name != "" {
			out = append(out, name)
		}
	}
	return out, rest, nil
}

func boolByte(b bool) byte {
	if b {
		return 1
	}
	return 0
}
