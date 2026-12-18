// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package confaudit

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
)

// ReadCommands is the one read-only command run on each equipment to read
// its configuration. The command is fixed by GHOST, never given by the
// caller: the collection cannot be turned into remote execution.
var ReadCommands = map[string]string{
	PlatformMikroTik:  "/export",
	PlatformPfSense:   "cat /conf/config.xml",
	PlatformCiscoIOS:  "show running-config",
	PlatformFortiGate: "show",
	PlatformNginx:     "nginx -T",
}

// Source reads an equipment's configuration (SSH here; an API or a stub in
// tests and offline use).
type Source interface {
	Read(ctx context.Context, platform, host string) (string, error)
}

// Collect reads the configuration through src and wraps it as an export.
// The caller is the collection step of an authorised assessment: it has
// passed the decision point and journaled the collection before calling.
func Collect(ctx context.Context, src Source, platform, host string, now time.Time) (Export, error) {
	cfg, err := src.Read(ctx, platform, host)
	if err != nil {
		return Export{}, err
	}
	e, err := ImportConfig(platform, host, cfg, now)
	if err != nil {
		return Export{}, err
	}
	e.Collector = "ssh:" + platform
	return e, nil
}

// SSHSource reads a configuration over SSH with a read-only account (its
// credentials come from the vault, E2). The host key is pinned: an unknown
// key refuses the connection.
type SSHSource struct {
	// Addr is host:port; Dial goes through GHOST's egress (scope check).
	Addr    string
	Dial    func(ctx context.Context, network, addr string) (net.Conn, error)
	User    string
	Auth    []ssh.AuthMethod
	HostKey ssh.PublicKey
	Timeout time.Duration
}

// MaxRead bounds what is read from the equipment.
const MaxRead = MaxConfigBytes

func (s SSHSource) Read(ctx context.Context, platform, host string) (string, error) {
	cmd, ok := ReadCommands[platform]
	if !ok {
		return "", fmt.Errorf("confaudit: no SSH reading for %q (import the configuration file)", platform)
	}
	if s.HostKey == nil || s.Dial == nil || s.User == "" || len(s.Auth) == 0 {
		return "", errors.New("confaudit: SSH source needs a pinned host key, a dialer and credentials")
	}
	t := s.Timeout
	if t <= 0 {
		t = 30 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, t)
	defer cancel()
	conn, err := s.Dial(ctx, "tcp", s.Addr)
	if err != nil {
		return "", err
	}
	defer conn.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	cc, chans, reqs, err := ssh.NewClientConn(conn, s.Addr, pqtls.SSH(&ssh.ClientConfig{
		User: s.User, Auth: s.Auth, HostKeyCallback: ssh.FixedHostKey(s.HostKey), Timeout: t,
	}))
	if err != nil {
		return "", fmt.Errorf("confaudit: SSH to %s: %w", host, err)
	}
	client := ssh.NewClient(cc, chans, reqs)
	defer client.Close()
	sess, err := client.NewSession()
	if err != nil {
		return "", err
	}
	defer sess.Close()
	var out bytes.Buffer
	stdout, err := sess.StdoutPipe()
	if err != nil {
		return "", err
	}
	if err := sess.Start(cmd); err != nil {
		return "", err
	}
	if _, err := io.Copy(&out, io.LimitReader(stdout, MaxRead+1)); err != nil {
		return "", err
	}
	if out.Len() > MaxRead {
		return "", errors.New("confaudit: configuration too large")
	}
	if err := sess.Wait(); err != nil {
		return "", fmt.Errorf("confaudit: %q on %s: %w", cmd, host, err)
	}
	return out.String(), nil
}

// StaticSource serves configurations held in memory (tests, offline).
type StaticSource map[string]string

func (s StaticSource) Read(_ context.Context, platform, host string) (string, error) {
	c, ok := s[platform+":"+host]
	if !ok {
		return "", fmt.Errorf("confaudit: no configuration for %s:%s", platform, host)
	}
	return c, nil
}
