// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package confaudit

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"net"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// sshDevice is an in-process SSH server answering the read command only.
func sshDevice(t *testing.T, config string) (addr string, key ssh.PublicKey, got chan string) {
	t.Helper()
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &ssh.ServerConfig{PasswordCallback: func(c ssh.ConnMetadata, p []byte) (*ssh.Permissions, error) {
		if c.User() == "audit" && string(p) == "lecture" {
			return nil, nil
		}
		return nil, ssh.ErrNoAuth
	}}
	cfg.AddHostKey(signer)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	got = make(chan string, 4)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				_, chans, reqs, err := ssh.NewServerConn(c, cfg)
				if err != nil {
					return
				}
				go ssh.DiscardRequests(reqs)
				for nc := range chans {
					ch, rq, _ := nc.Accept()
					for r := range rq {
						if r.Type == "exec" {
							got <- string(r.Payload[4:])
							r.Reply(true, nil)
							ch.Write([]byte(config))
							ch.SendRequest("exit-status", false, []byte{0, 0, 0, 0})
							ch.Close()
						}
					}
				}
			}()
		}
	}()
	return ln.Addr().String(), signer.PublicKey(), got
}

func TestSSHSourceReadsWithPinnedKey(t *testing.T) {
	addr, key, got := sshDevice(t, "/ip service\nset telnet disabled=no\n")
	var d net.Dialer
	src := SSHSource{Addr: addr, Dial: d.DialContext, User: "audit", Auth: []ssh.AuthMethod{ssh.Password("lecture")}, HostKey: key, Timeout: 5 * time.Second}
	e, err := Collect(context.Background(), src, PlatformMikroTik, "r1", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if cmd := <-got; cmd != "/export" {
		t.Fatalf("command %q", cmd)
	}
	if e.Collector != "ssh:mikrotik" || e.Data["config"] == "" {
		t.Fatalf("%+v", e)
	}
	// Another host key: refused.
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	other, _ := ssh.NewSignerFromKey(priv)
	src.HostKey = other.PublicKey()
	if _, err := src.Read(context.Background(), PlatformMikroTik, "r1"); err == nil {
		t.Fatal("unpinned host key accepted")
	}
	// No SSH reading for PostgreSQL: import the files instead.
	src.HostKey = key
	if _, err := src.Read(context.Background(), PlatformPostgres, "db"); err == nil {
		t.Fatal("postgresql read over SSH")
	}
}

func TestStaticSource(t *testing.T) {
	s := StaticSource{"nginx:web": "server_tokens off;"}
	if _, err := Collect(context.Background(), s, PlatformNginx, "web", time.Now()); err != nil {
		t.Fatal(err)
	}
	if _, err := Collect(context.Background(), s, PlatformNginx, "other", time.Now()); err == nil {
		t.Fatal("missing configuration accepted")
	}
}
