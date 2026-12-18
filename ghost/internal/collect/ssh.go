// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package collect

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"github.com/SamGhosted/SENTINEL/ghost/internal/pqtls"
	"io"
	"net"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/SamGhosted/SENTINEL/ghost/internal/vault"
)

// SSHRunner opens a read-only SSH session and runs a script on standard
// input. It authenticates with a vault credential (password or private key).
// The host key is checked against a known-hosts callback the caller supplies;
// GHOST does not blindly trust an unknown host.
type SSHRunner struct {
	Cred vault.Secret
	// HostKey verifies the server's key. Required: a nil callback is refused,
	// so collection never trusts an unverified host.
	HostKey ssh.HostKeyCallback
	// Port defaults to 22.
	Port int
	// Timeout bounds the whole session (default 30 s).
	Timeout time.Duration
	// Dial is the dialer (injected for tests); default net.Dialer.
	Dial func(ctx context.Context, network, addr string) (net.Conn, error)
}

// Run connects to host, runs "sh -s" with script on standard input, and
// returns standard output.
func (r SSHRunner) Run(ctx context.Context, host string, script []byte) ([]byte, error) {
	if r.HostKey == nil {
		return nil, errors.New("ssh: a host-key callback is required (no blind trust)")
	}
	auth, err := r.authMethods()
	if err != nil {
		return nil, err
	}
	port := r.Port
	if port == 0 {
		port = 22
	}
	timeout := r.Timeout
	if timeout == 0 {
		timeout = 30 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	dial := r.Dial
	if dial == nil {
		d := net.Dialer{}
		dial = d.DialContext
	}
	addr := net.JoinHostPort(host, fmt.Sprint(port))
	conn, err := dial(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	cfg := pqtls.SSH(&ssh.ClientConfig{User: r.Cred.Username, Auth: auth, HostKeyCallback: r.HostKey, Timeout: timeout})
	sc, chans, reqs, err := ssh.NewClientConn(conn, addr, cfg)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	client := ssh.NewClient(sc, chans, reqs)
	defer client.Close()

	sess, err := client.NewSession()
	if err != nil {
		return nil, err
	}
	defer sess.Close()
	sess.Stdin = bytes.NewReader(script)
	var out bytes.Buffer
	sess.Stdout = &limitedWriter{w: &out, n: MaxOutput}
	sess.Stderr = io.Discard
	if err := sess.Run("sh -s"); err != nil {
		// A non-zero exit with usable output is not fatal: the collector may
		// warn on stderr yet still write a valid export.
		if out.Len() == 0 {
			return nil, err
		}
	}
	return out.Bytes(), nil
}

func (r SSHRunner) authMethods() ([]ssh.AuthMethod, error) {
	var m []ssh.AuthMethod
	if r.Cred.PrivateKey != "" {
		signer, err := ssh.ParsePrivateKey([]byte(r.Cred.PrivateKey))
		if err != nil {
			return nil, fmt.Errorf("ssh: private key: %w", err)
		}
		m = append(m, ssh.PublicKeys(signer))
	}
	if r.Cred.Password != "" {
		m = append(m, ssh.Password(r.Cred.Password))
	}
	if len(m) == 0 {
		return nil, errors.New("ssh: credential has neither a password nor a private key")
	}
	return m, nil
}

// limitedWriter stops after n bytes.
type limitedWriter struct {
	w io.Writer
	n int
}

func (l *limitedWriter) Write(p []byte) (int, error) {
	if l.n <= 0 {
		return len(p), nil
	}
	if len(p) > l.n {
		p = p[:l.n]
	}
	n, err := l.w.Write(p)
	l.n -= n
	return n, err
}
