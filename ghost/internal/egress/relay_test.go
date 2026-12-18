// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package egress

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
	"golang.org/x/crypto/ssh"
)

// echoListener is a backend target: it echoes whatever it is sent. It stands
// for an in-scope asset only reachable from inside the relay's segment.
func echoListener(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Skip("no loopback:", err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() { _, _ = io.Copy(c, c); _ = c.Close() }()
		}
	}()
	return l.Addr().String()
}

// relayServer is an in-process SSH server that forwards direct-tcpip channels
// to the real backend. It returns its address, its host key, and a signer for
// the one authorised account. It never offers a shell or exec: only
// connection forwarding, like the relay model requires.
func relayServer(t *testing.T) (addr string, hostKey ssh.PublicKey, client ssh.Signer) {
	t.Helper()
	_, hostPriv, _ := ed25519.GenerateKey(rand.Reader)
	hostSigner, err := ssh.NewSignerFromSigner(hostPriv)
	if err != nil {
		t.Fatal(err)
	}
	_, cliPriv, _ := ed25519.GenerateKey(rand.Reader)
	cliSigner, err := ssh.NewSignerFromSigner(cliPriv)
	if err != nil {
		t.Fatal(err)
	}
	authorized := cliSigner.PublicKey().Marshal()
	cfg := &ssh.ServerConfig{
		PublicKeyCallback: func(_ ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			if bytes.Equal(key.Marshal(), authorized) {
				return &ssh.Permissions{}, nil
			}
			return nil, fmt.Errorf("unknown key")
		},
	}
	cfg.AddHostKey(hostSigner)
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Skip("no loopback:", err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go serveRelay(c, cfg)
		}
	}()
	return l.Addr().String(), hostSigner.PublicKey(), cliSigner
}

func serveRelay(c net.Conn, cfg *ssh.ServerConfig) {
	sc, chans, reqs, err := ssh.NewServerConn(c, cfg)
	if err != nil {
		_ = c.Close()
		return
	}
	defer func() { _ = sc.Close() }()
	go ssh.DiscardRequests(reqs)
	for nc := range chans {
		if nc.ChannelType() != "direct-tcpip" {
			_ = nc.Reject(ssh.UnknownChannelType, "only direct-tcpip")
			continue
		}
		var p struct {
			Host     string
			Port     uint32
			OrigHost string
			OrigPort uint32
		}
		if err := ssh.Unmarshal(nc.ExtraData(), &p); err != nil {
			_ = nc.Reject(ssh.ConnectionFailed, "bad payload")
			continue
		}
		backend, err := net.Dial("tcp", net.JoinHostPort(p.Host, strconv.Itoa(int(p.Port))))
		if err != nil {
			_ = nc.Reject(ssh.ConnectionFailed, "backend unreachable")
			continue
		}
		ch, chReqs, err := nc.Accept()
		if err != nil {
			_ = backend.Close()
			continue
		}
		go ssh.DiscardRequests(chReqs)
		go func() { _, _ = io.Copy(ch, backend); _ = ch.Close() }()
		go func() { _, _ = io.Copy(backend, ch); _ = backend.Close() }()
	}
}

// relayToken lists the relay and the backend as targets (both loopback, two
// ports), so both the relay host and the final target are in scope.
func relayToken(clock Clock, relayAddr, backendAddr string) model.ExecutionToken {
	_, rp, _ := net.SplitHostPort(relayAddr)
	_, bp, _ := net.SplitHostPort(backendAddr)
	rpi, _ := strconv.Atoi(rp)
	bpi, _ := strconv.Atoi(bp)
	return token(clock, "relay-r1", []string{"127.0.0.1"}, []int{rpi, bpi}, 50)
}

func TestRelayReachesInScopeTarget(t *testing.T) {
	backend := echoListener(t)
	relayAddr, hostKey, cli := relayServer(t)
	clock := &fakeClock{t: t0}
	rec := &recorder{}
	c := newController(t, clock, rec.journal)
	s := open(t, c, relayToken(clock, relayAddr, backend))

	r, err := s.OpenRelay(bg, RelayConfig{
		Address: relayAddr, User: "auditor",
		Auth:    []ssh.AuthMethod{ssh.PublicKeys(cli)},
		HostKey: hostKey,
	})
	if err != nil {
		t.Fatalf("OpenRelay: %v", err)
	}
	defer r.Close()

	conn, err := r.DialContext(bg, "tcp", backend)
	if err != nil {
		t.Fatalf("relay dial: %v", err)
	}
	msg := []byte("through the relay")
	if _, err := conn.Write(msg); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, msg) {
		t.Fatalf("echo = %q, want %q", got, msg)
	}
	_ = conn.Close()

	if n := len(rec.kinds("egress.relay.open")); n != 1 {
		t.Fatalf("%d relay.open events", n)
	}
	rc := rec.kinds("egress.relay.connect")
	if len(rc) != 1 || rc[0].Data["destination"] != backend || rc[0].Data["relay"] != relayAddr {
		t.Fatalf("relay.connect events = %+v", rc)
	}
}

func TestRelayRefusesOutOfScope(t *testing.T) {
	backend := echoListener(t)
	relayAddr, hostKey, cli := relayServer(t)
	clock := &fakeClock{t: t0}
	rec := &recorder{}
	c := newController(t, clock, rec.journal)
	// Token covers only the relay, not the backend.
	_, rp, _ := net.SplitHostPort(relayAddr)
	rpi, _ := strconv.Atoi(rp)
	s := open(t, c, token(clock, "relay-r1", []string{"127.0.0.1"}, []int{rpi}, 50))

	r, err := s.OpenRelay(bg, RelayConfig{
		Address: relayAddr, User: "auditor",
		Auth:    []ssh.AuthMethod{ssh.PublicKeys(cli)},
		HostKey: hostKey,
	})
	if err != nil {
		t.Fatalf("OpenRelay: %v", err)
	}
	defer r.Close()

	// The backend is out of the token: the gate refuses before any channel is
	// opened, exactly as a direct dial would.
	if _, err := r.DialContext(bg, "tcp", backend); err == nil {
		t.Fatal("relay reached an out-of-scope target")
	} else if !errors.Is(err, ErrDenied) {
		t.Fatalf("err = %v, want ErrDenied", err)
	}
	if d := rec.kinds("egress.denied"); len(d) != 1 || d[0].Data["destination"] != backend {
		t.Fatalf("denied events = %+v", d)
	}
}

func TestRelayTCPOnly(t *testing.T) {
	backend := echoListener(t)
	relayAddr, hostKey, cli := relayServer(t)
	clock := &fakeClock{t: t0}
	c := newController(t, clock, nil)
	s := open(t, c, relayToken(clock, relayAddr, backend))
	r, err := s.OpenRelay(bg, RelayConfig{
		Address: relayAddr, User: "auditor",
		Auth:    []ssh.AuthMethod{ssh.PublicKeys(cli)},
		HostKey: hostKey,
	})
	if err != nil {
		t.Fatalf("OpenRelay: %v", err)
	}
	defer r.Close()
	if _, err := r.DialContext(bg, "udp", backend); err == nil {
		t.Fatal("relay carried udp")
	} else if !errors.Is(err, ErrDenied) {
		t.Fatalf("err = %v, want ErrDenied", err)
	}
}

func TestRelayRejectsWrongHostKey(t *testing.T) {
	relayAddr, _, cli := relayServer(t)
	// A host key that is not the relay's.
	otherPub, _, _ := ed25519.GenerateKey(rand.Reader)
	wrong, err := ssh.NewPublicKey(otherPub)
	if err != nil {
		t.Fatal(err)
	}
	clock := &fakeClock{t: t0}
	c := newController(t, clock, nil)
	s := open(t, c, token(clock, "relay-r1", []string{"127.0.0.1"}, []int{portOf(relayAddr)}, 50))
	if _, err := s.OpenRelay(bg, RelayConfig{
		Address: relayAddr, User: "auditor",
		Auth:    []ssh.AuthMethod{ssh.PublicKeys(cli)},
		HostKey: wrong,
	}); err == nil {
		t.Fatal("accepted a relay with the wrong host key")
	}
}

func TestRelayNeedsHostKeyAndAuth(t *testing.T) {
	clock := &fakeClock{t: t0}
	c := newController(t, clock, nil)
	s := open(t, c, token(clock, "relay-r1", []string{"127.0.0.1"}, []int{2222}, 50))
	cases := []RelayConfig{
		{Address: "127.0.0.1:2222", Auth: []ssh.AuthMethod{ssh.Password("x")}},            // no user
		{Address: "127.0.0.1:2222", User: "a"},                                            // no auth
		{Address: "127.0.0.1:2222", User: "a", Auth: []ssh.AuthMethod{ssh.Password("x")}}, // no host key
	}
	for i, rc := range cases {
		if _, err := s.OpenRelay(bg, rc); err == nil {
			t.Fatalf("case %d: accepted an incomplete relay config", i)
		}
	}
}

func TestRelayTornDownWhenSessionEnds(t *testing.T) {
	backend := echoListener(t)
	relayAddr, hostKey, cli := relayServer(t)
	clock := &fakeClock{t: t0}
	c := newController(t, clock, nil)
	s := open(t, c, relayToken(clock, relayAddr, backend))
	r, err := s.OpenRelay(bg, RelayConfig{
		Address: relayAddr, User: "auditor",
		Auth:    []ssh.AuthMethod{ssh.PublicKeys(cli)},
		HostKey: hostKey,
	})
	if err != nil {
		t.Fatalf("OpenRelay: %v", err)
	}
	// Ending the session tears the relay down and refuses further dials.
	s.Close()
	// Give the teardown hook a moment to run.
	time.Sleep(20 * time.Millisecond)
	if _, err := r.DialContext(bg, "tcp", backend); err == nil {
		t.Fatal("relay dialed after the session ended")
	}
	// The SSH transport is closed: a raw dial on the client fails too.
	if _, err := r.client.Dial("tcp", backend); err == nil {
		t.Fatal("relay transport still open after session end")
	}
	r.Close() // idempotent
}

func portOf(addr string) int {
	_, p, _ := net.SplitHostPort(addr)
	n, _ := strconv.Atoi(p)
	return n
}
