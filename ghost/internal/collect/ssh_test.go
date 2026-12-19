// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package collect

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/SamGhosted/SENTINEL/ghost/internal/vault"
)

// A tiny in-memory SSH server that answers "sh -s" by echoing a fixed export,
// to exercise SSHRunner end to end (connection, password auth, host-key
// verification, session) without a real host.
func TestSSHRunnerEndToEnd(t *testing.T) {
	hostKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	signer, err := ssh.NewSignerFromKey(hostKey)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go serveSSH(ln, signer)

	host, portStr, _ := net.SplitHostPort(ln.Addr().String())
	var port int
	_, _ = fmt.Sscan(portStr, &port)

	r := SSHRunner{
		Cred:    vault.Secret{Username: "roott", Password: "pw"},
		HostKey: ssh.FixedHostKey(signer.PublicKey()),
		Port:    port,
		Timeout: 5 * time.Second,
	}
	out, err := r.Run(context.Background(), host, []byte("ignored by the stub"))
	if err != nil {
		t.Fatal(err)
	}
	if string(out) != linuxExport {
		t.Fatalf("output: %s", out)
	}

	// A wrong host key is refused (same server, a different expected key).
	other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	osig, _ := ssh.NewSignerFromKey(other)
	rBad := r
	rBad.HostKey = ssh.FixedHostKey(osig.PublicKey())
	if _, err := rBad.Run(context.Background(), host, nil); err == nil {
		t.Fatal("a wrong host key was accepted")
	}

	// No host-key callback is refused outright.
	rNil := r
	rNil.HostKey = nil
	if _, err := rNil.Run(context.Background(), host, nil); err == nil {
		t.Fatal("missing host-key callback accepted")
	}
}

func serveSSH(ln net.Listener, signer ssh.Signer) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		go handleSSH(conn, signer)
	}
}

func handleSSH(conn net.Conn, signer ssh.Signer) {
	cfg := &ssh.ServerConfig{PasswordCallback: func(_ ssh.ConnMetadata, pw []byte) (*ssh.Permissions, error) {
		if string(pw) == "wrong" {
			return nil, errors.New("refused")
		}
		return nil, nil
	}}
	cfg.AddHostKey(signer)
	sc, chans, reqs, err := ssh.NewServerConn(conn, cfg)
	if err != nil {
		return
	}
	defer sc.Close()
	go ssh.DiscardRequests(reqs)
	for nc := range chans {
		if nc.ChannelType() != "session" {
			_ = nc.Reject(ssh.UnknownChannelType, "no")
			continue
		}
		ch, creqs, err := nc.Accept()
		if err != nil {
			return
		}
		go func() {
			for req := range creqs {
				if req.Type == "exec" {
					_, _ = io.WriteString(ch, linuxExport)
					_ = req.Reply(true, nil)
					_, _ = ch.SendRequest("exit-status", false, []byte{0, 0, 0, 0})
					_ = ch.Close()
				} else {
					_ = req.Reply(false, nil)
				}
			}
		}()
	}
}

func testKey(t *testing.T, seed byte) ssh.PublicKey {
	k, err := ecdsa.GenerateKey(elliptic.P256(), deterministicRand(seed))
	if err != nil {
		t.Fatal(err)
	}
	pub, err := ssh.NewPublicKey(&k.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return pub
}

type seededReader struct{ b byte }

func (s *seededReader) Read(p []byte) (int, error) {
	for i := range p {
		s.b = s.b*31 + 7
		p[i] = s.b
	}
	return len(p), nil
}

func deterministicRand(seed byte) *seededReader { return &seededReader{b: seed} }

func vaultOpen(t *testing.T, dir string) (*vault.Vault, *ecdsa.PrivateKey) {
	v, err := vault.Open(dir+"/vault.json", "pw")
	if err != nil {
		t.Fatal(err)
	}
	if err := v.Put(vault.Entry{ID: "c1", Kind: vault.KindSSH, Label: "l", Scope: []string{"10.66.0.0/24"}},
		vault.Secret{Username: "roott", Password: "pw"}); err != nil {
		t.Fatal(err)
	}
	return v, nil
}

func timeNow() time.Time { return time.Date(2026, 11, 27, 10, 0, 0, 0, time.UTC) }

// fakeSSHDial returns a dialer that connects to a real in-memory SSH server
// (TCP on loopback) serving the fixed export, so the scheduler runs without a
// real host. Every Dial reaches the same server, whatever the address asked.
func fakeSSHDial(t *testing.T) func(ctx context.Context, network, addr string) (net.Conn, error) {
	hostKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	signer, _ := ssh.NewSignerFromKey(hostKey)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go serveSSH(ln, signer)
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "tcp", ln.Addr().String())
	}
}
