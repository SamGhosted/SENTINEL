// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package dbaudit

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
)

// ---- SQL Server: the TDS PRELOGIN every client sends first (MS-TDS
// §2.2.6.5). The answer gives the server version and its encryption mode;
// no login is ever sent.

const (
	tdsPrelogin      = 0x12
	tdsReply         = 0x04
	tdsOptVersion    = 0x00
	tdsOptEncryption = 0x01
	tdsOptTerminator = 0xff
	tdsEncryptOff    = 0x00 // only the login is encrypted
	tdsEncryptOn     = 0x01
	tdsEncryptNotSup = 0x02
	tdsEncryptReq    = 0x03
	tdsMaxPacket     = 4096
	elasticMaxBody   = 8192
	mongoMaxReply    = 16384
	mongoOpMsg       = 2013
)

func mssqlPrelogin(conn net.Conn, svc *Service) error {
	// Options table: VERSION (offset, length 6), ENCRYPTION (length 1), then
	// the terminator; then the data. Offsets count from the end of the header.
	opts := []byte{tdsOptVersion, 0, 11, 0, 6, tdsOptEncryption, 0, 17, 0, 1, tdsOptTerminator}
	data := append(make([]byte, 6), tdsEncryptOff) // client version 0, encryption: off
	body := append(opts, data...)
	pkt := make([]byte, 8, 8+len(body))
	pkt[0], pkt[1] = tdsPrelogin, 0x01                       // status: end of message
	binary.BigEndian.PutUint16(pkt[2:], uint16(8+len(body))) // #nosec G115 -- fixed small packet
	pkt[6] = 1                                               // packet id
	pkt = append(pkt, body...)
	if _, err := conn.Write(pkt); err != nil {
		return err
	}
	var hdr [8]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		return err
	}
	n := int(binary.BigEndian.Uint16(hdr[2:]))
	if hdr[0] != tdsReply || n < 8+5 || n > tdsMaxPacket {
		return errors.New("not a TDS PRELOGIN answer")
	}
	msg := make([]byte, n-8)
	if _, err := io.ReadFull(conn, msg); err != nil {
		return err
	}
	enc := -1
	for i := 0; i < len(msg) && msg[i] != tdsOptTerminator; i += 5 {
		if i+5 > len(msg) {
			return errors.New("truncated PRELOGIN options")
		}
		tok, off, ln := msg[i], int(binary.BigEndian.Uint16(msg[i+1:])), int(binary.BigEndian.Uint16(msg[i+3:]))
		if off+ln > len(msg) {
			return errors.New("PRELOGIN option out of bounds")
		}
		switch {
		case tok == tdsOptVersion && ln >= 4:
			v := msg[off : off+ln]
			svc.Version = fmt.Sprintf("%d.%d.%d", v[0], v[1], binary.BigEndian.Uint16(v[2:4]))
		case tok == tdsOptEncryption && ln >= 1:
			enc = int(msg[off])
		}
	}
	if enc < 0 {
		return errors.New("PRELOGIN answer without encryption option")
	}
	svc.Identified, svc.TLSKnown = true, true
	switch enc {
	case tdsEncryptOn, tdsEncryptReq:
		svc.TLSOffered = true
	case tdsEncryptOff:
		svc.TLSOffered = false
		svc.Note = "encryption off: only the login is encrypted, the data travels in clear"
	case tdsEncryptNotSup:
		svc.TLSOffered = false
		svc.Note = "encryption not supported"
	}
	return nil
}

// ---- Elasticsearch / OpenSearch: one GET of the root. An answer with the
// cluster description means the API is open without authentication.

func elasticRoot(conn net.Conn, host string, svc *Service) error {
	req := "GET / HTTP/1.1\r\nHost: " + host + "\r\nUser-Agent: GHOST-inventory\r\nAccept: application/json\r\nConnection: close\r\n\r\n"
	if _, err := conn.Write([]byte(req)); err != nil {
		return err
	}
	resp, err := http.ReadResponse(bufio.NewReader(io.LimitReader(conn, elasticMaxBody+4096)), nil)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, elasticMaxBody))
	svc.TLSKnown, svc.TLSOffered = true, false // it answered plain HTTP
	switch {
	case resp.StatusCode == http.StatusOK && bytes.Contains(body, []byte(`"cluster_name"`)):
		svc.Identified, svc.AuthKnown, svc.NoAuthentication = true, true, true
		if i := bytes.Index(body, []byte(`"number"`)); i >= 0 {
			rest := body[i+len(`"number"`):]
			if a := bytes.IndexByte(rest, '"'); a >= 0 {
				if b := bytes.IndexByte(rest[a+1:], '"'); b >= 0 && b < 40 {
					svc.Version = string(rest[a+1 : a+1+b])
				}
			}
		}
	case resp.StatusCode == http.StatusUnauthorized && strings.Contains(strings.ToLower(resp.Header.Get("WWW-Authenticate")), "realm"):
		svc.Identified, svc.AuthKnown, svc.NoAuthentication = true, true, false
	default:
		return fmt.Errorf("not an Elasticsearch answer (HTTP %d)", resp.StatusCode)
	}
	return nil
}

// ---- MongoDB: the hello command, which a server answers before any
// authentication (it is how drivers discover it). Only the wire version is
// kept; nothing is listed or read.

func mongoHello(conn net.Conn, svc *Service) error {
	doc := bsonDoc(bsonInt32("hello", 1), bsonString("$db", "admin"))
	msg := make([]byte, 16, 16+5+len(doc))
	msg = append(msg, 0, 0, 0, 0) // flags
	msg = append(msg, 0)          // section kind 0: body
	msg = append(msg, doc...)
	binary.LittleEndian.PutUint32(msg[0:], uint32(len(msg))) // #nosec G115 -- small fixed message
	binary.LittleEndian.PutUint32(msg[4:], 1)                // request id
	binary.LittleEndian.PutUint32(msg[12:], mongoOpMsg)
	if _, err := conn.Write(msg); err != nil {
		return err
	}
	var hdr [16]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		return err
	}
	n := int(binary.LittleEndian.Uint32(hdr[0:]))
	if n < 16+5+5 || n > mongoMaxReply || binary.LittleEndian.Uint32(hdr[12:]) != mongoOpMsg || binary.LittleEndian.Uint32(hdr[8:]) != 1 {
		return errors.New("not a MongoDB answer")
	}
	body := make([]byte, n-16)
	if _, err := io.ReadFull(conn, body); err != nil {
		return err
	}
	if !bytes.Contains(body, []byte("maxWireVersion")) {
		return errors.New("MongoDB answer without hello fields")
	}
	svc.Identified = true
	if i := bytes.Index(body, []byte("maxWireVersion\x00")); i > 0 && body[i-1] == 0x10 && i+15+4 <= len(body) {
		svc.Version = fmt.Sprintf("wire %d", int32(binary.LittleEndian.Uint32(body[i+15:]))) // #nosec G115 -- int32 field
	}
	return nil
}

func bsonDoc(elems ...[]byte) []byte {
	var b []byte
	for _, e := range elems {
		b = append(b, e...)
	}
	out := binary.LittleEndian.AppendUint32(nil, uint32(4+len(b)+1)) // #nosec G115 -- small document
	return append(append(out, b...), 0)
}

func bsonInt32(name string, v int32) []byte {
	b := append([]byte{0x10}, name...)
	b = append(b, 0)
	return binary.LittleEndian.AppendUint32(b, uint32(v)) // #nosec G115 -- int32 encoding
}

func bsonString(name, v string) []byte {
	b := append([]byte{0x02}, name...)
	b = append(b, 0)
	b = binary.LittleEndian.AppendUint32(b, uint32(len(v)+1)) // #nosec G115 -- short constant
	return append(append(b, v...), 0)
}
