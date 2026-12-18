// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package dbaudit

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"syscall"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/engines/netinv"
)

const (
	mysqlMaxPacket   = 4096
	mysqlCapSSL      = 0x0800 // CLIENT_SSL in the lower capability flags
	postgresSSLCode  = 80877103
	redisMaxLine     = 256
	maxVersionLength = 64
)

// probe makes one connection and performs the opening step of the declared
// protocol (see the package comment). No login is ever attempted.
func probe(ctx context.Context, d netinv.Dialer, host string, port int, env netinv.ProbeEnv) (netinv.Result, error) {
	kind, err := kindFor(env.Params, port)
	if err != nil {
		return netinv.Result{}, err // fail closed: never guess a protocol
	}
	dctx, cancel := context.WithTimeout(ctx, env.ConnectTimeout)
	defer cancel()
	conn, err := d.DialContext(dctx, "tcp", netinv.Address(host, port))
	if err != nil {
		if netinv.Fatal(ctx, err) {
			return netinv.Result{}, fmt.Errorf("dbaudit: %w", err)
		}
		if errors.Is(err, syscall.ECONNREFUSED) {
			return netinv.Result{State: netinv.Closed}, nil
		}
		return netinv.Result{State: netinv.NoResponse}, nil
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(env.ConnectTimeout + env.ReadTimeout))

	svc := Service{Port: port, Protocol: "tcp", Kind: kind}
	switch kind {
	case KindMySQL:
		err = mysqlGreeting(conn, &svc)
	case KindPostgres:
		err = postgresSSLRequest(conn, &svc)
	case KindMSSQL:
		err = mssqlPrelogin(conn, &svc)
	case KindElastic:
		err = elasticRoot(conn, host, &svc)
	case KindMongo:
		err = mongoHello(conn, &svc)
	default:
		err = redisPing(conn, &svc)
	}
	if err != nil {
		if netinv.Fatal(ctx, err) {
			return netinv.Result{}, fmt.Errorf("dbaudit: %w", err)
		}
		svc.Note = netinv.OneLine("no " + kind + " answer: " + err.Error())
	}
	return netinv.Result{State: netinv.Open, Identified: svc.Identified, Service: svc}, nil
}

// mysqlGreeting reads the packet a MySQL/MariaDB server sends first. The
// engine sends nothing on this connection.
func mysqlGreeting(conn net.Conn, svc *Service) error {
	var hdr [4]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		return err
	}
	n := int(hdr[0]) | int(hdr[1])<<8 | int(hdr[2])<<16
	if n < 1 || n > mysqlMaxPacket {
		return fmt.Errorf("packet length %d out of bounds", n)
	}
	p := make([]byte, n)
	if _, err := io.ReadFull(conn, p); err != nil {
		return err
	}
	switch p[0] {
	case 0x0a: // protocol version 10: the normal greeting
		end := bytes.IndexByte(p[1:], 0)
		if end < 0 || end > maxVersionLength {
			return errors.New("malformed greeting")
		}
		svc.Identified = true
		svc.Version = netinv.OneLine(string(p[1 : 1+end]))
		// After the version: thread id (4), auth data (8), filler (1), then
		// the lower capability flags (2).
		if rest := p[1+end+1:]; len(rest) >= 4+8+1+2 {
			caps := binary.LittleEndian.Uint16(rest[13:])
			svc.TLSKnown, svc.TLSOffered = true, caps&mysqlCapSSL != 0
		}
	case 0xff: // an error packet: the server refuses this client host
		if len(p) < 3 {
			return errors.New("malformed error packet")
		}
		svc.Identified = true
		svc.Note = fmt.Sprintf("the server refused the connection (error %d)", binary.LittleEndian.Uint16(p[1:]))
	default:
		return errors.New("not a MySQL greeting")
	}
	return nil
}

// postgresSSLRequest sends the SSLRequest message and reads the single-byte
// answer: 'S' (TLS offered) or 'N' (not offered).
func postgresSSLRequest(conn net.Conn, svc *Service) error {
	var msg [8]byte
	binary.BigEndian.PutUint32(msg[0:], 8)
	binary.BigEndian.PutUint32(msg[4:], postgresSSLCode)
	if _, err := conn.Write(msg[:]); err != nil {
		return err
	}
	var ans [1]byte
	if _, err := io.ReadFull(conn, ans[:]); err != nil {
		return err
	}
	switch ans[0] {
	case 'S':
		svc.Identified, svc.TLSKnown, svc.TLSOffered = true, true, true
	case 'N':
		svc.Identified, svc.TLSKnown, svc.TLSOffered = true, true, false
	default:
		return errors.New("not a PostgreSQL SSLRequest answer")
	}
	return nil
}

// redisPing sends the inert PING command and reads the one-line answer.
func redisPing(conn net.Conn, svc *Service) error {
	if _, err := conn.Write([]byte("PING\r\n")); err != nil {
		return err
	}
	line, err := bufio.NewReaderSize(io.LimitReader(conn, redisMaxLine), redisMaxLine).ReadString('\n')
	if err != nil && line == "" {
		return err
	}
	line = strings.TrimSpace(line)
	switch {
	case line == "+PONG":
		svc.Identified, svc.AuthKnown, svc.NoAuthentication = true, true, true
	case strings.HasPrefix(line, "-NOAUTH"):
		svc.Identified, svc.AuthKnown, svc.NoAuthentication = true, true, false
	case strings.HasPrefix(line, "-DENIED"):
		svc.Identified, svc.AuthKnown, svc.NoAuthentication = true, true, false
		svc.Note = "protected mode: connections from other hosts are refused"
	default:
		return errors.New("not a Redis answer")
	}
	return nil
}
