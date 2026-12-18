// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package dbaudit

import (
	"bufio"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
)

// preloginReply answers a TDS PRELOGIN with version 16.0.1000 and enc.
func preloginReply(enc byte) func(net.Conn) {
	return func(c net.Conn) {
		var hdr [8]byte
		if _, err := io.ReadFull(c, hdr[:]); err != nil || hdr[0] != tdsPrelogin {
			return
		}
		rest := make([]byte, int(binary.BigEndian.Uint16(hdr[2:]))-8)
		_, _ = io.ReadFull(c, rest)
		opts := []byte{tdsOptVersion, 0, 11, 0, 6, tdsOptEncryption, 0, 17, 0, 1, tdsOptTerminator}
		data := []byte{16, 0, 0x03, 0xe8, 0, 0, enc}
		body := append(opts, data...)
		out := []byte{tdsReply, 1, 0, 0, 0, 0, 1, 0}
		binary.BigEndian.PutUint16(out[2:], uint16(8+len(body)))
		_, _ = c.Write(append(out, body...))
	}
}

func TestSQLServerPrelogin(t *testing.T) {
	addr, port := serve(t, preloginReply(tdsEncryptNotSup))
	svc, rules := run(t, addr, port, KindMSSQL)
	if !svc.Identified || svc.Version != "16.0.1000" || !svc.TLSKnown || svc.TLSOffered || !rules[RuleNoTLS] {
		t.Fatalf("not supported: %+v %v", svc, rules)
	}
	addr, port = serve(t, preloginReply(tdsEncryptReq))
	if svc, rules := run(t, addr, port, KindMSSQL); !svc.TLSOffered || rules[RuleNoTLS] {
		t.Fatalf("required: %+v %v", svc, rules)
	}
}

func elastic(status int, body, auth string) func(net.Conn) {
	return func(c net.Conn) {
		req, err := http.ReadRequest(bufio.NewReader(c))
		if err != nil || req.Method != http.MethodGet || req.URL.Path != "/" {
			return
		}
		h := "HTTP/1.1 " + itoa(status) + " " + http.StatusText(status) + "\r\nContent-Type: application/json\r\n"
		if auth != "" {
			h += "WWW-Authenticate: " + auth + "\r\n"
		}
		_, _ = c.Write([]byte(h + "Content-Length: " + itoa(len(body)) + "\r\n\r\n" + body))
	}
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	s := ""
	for ; n > 0; n /= 10 {
		s = string(rune('0'+n%10)) + s
	}
	return s
}

func TestElasticsearchOpenAndProtected(t *testing.T) {
	addr, port := serve(t, elastic(200, `{"name":"n1","cluster_name":"prod","version":{"number":"8.15.1"}}`, ""))
	svc, rules := run(t, addr, port, KindElastic)
	if !svc.Identified || svc.Version != "8.15.1" || !svc.NoAuthentication || !rules[RuleNoAuth] {
		t.Fatalf("open: %+v %v", svc, rules)
	}
	addr, port = serve(t, elastic(401, `{"error":"x"}`, `Basic realm="security"`))
	if svc, rules := run(t, addr, port, KindElastic); !svc.Identified || svc.NoAuthentication || rules[RuleNoAuth] {
		t.Fatalf("protected: %+v %v", svc, rules)
	}
}

func TestMongoHello(t *testing.T) {
	addr, port := serve(t, func(c net.Conn) {
		var hdr [16]byte
		if _, err := io.ReadFull(c, hdr[:]); err != nil {
			return
		}
		rest := make([]byte, int(binary.LittleEndian.Uint32(hdr[:]))-16)
		_, _ = io.ReadFull(c, rest)
		if !strings.Contains(string(rest), "hello") {
			return
		}
		doc := bsonDoc(bsonInt32("maxWireVersion", 21), bsonInt32("ok", 1))
		msg := make([]byte, 16, 64)
		msg = append(append(msg, 0, 0, 0, 0, 0), doc...)
		binary.LittleEndian.PutUint32(msg[0:], uint32(len(msg)))
		binary.LittleEndian.PutUint32(msg[8:], binary.LittleEndian.Uint32(hdr[4:]))
		binary.LittleEndian.PutUint32(msg[12:], mongoOpMsg)
		_, _ = c.Write(msg)
	})
	svc, _ := run(t, addr, port, KindMongo)
	if !svc.Identified || svc.Version != "wire 21" {
		t.Fatalf("mongo: %+v", svc)
	}
}
