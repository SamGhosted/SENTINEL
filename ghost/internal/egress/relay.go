// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package egress

import (
	"context"
	"errors"
	"fmt"
	"github.com/SamGhosted/SENTINEL/ghost/internal/pqtls"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
)

// Relay is the R7 "option A" bounded relay (D56, docs/ghost/RELAIS-SEGMENT.md):
// a connection path through an in-scope relay host that the client gives GHOST
// a read account on, used to reach other in-scope assets that are only
// reachable from inside that segment. It carries TCP only.
//
// A relay changes the vantage point inside the authorised perimeter; it never
// widens it. Every relayed connection passes the same gate a direct dial would
// (forbidden address, token scope, rate, journal-before), so a relay can reach
// nothing the token does not already cover. The mechanism is ephemeral: the SSH
// connection is opened for the mission and torn down when the session ends, and
// no command is ever run on the relay (only connection forwarding) — nothing is
// left behind. There is deliberately no support for persistence, for reaching
// out of scope, or for erasing traces: those are the D25 invariants, enforced
// by construction.
//
// *Relay implements Dialer, so an engine dials through it exactly as it dials
// through a Session.
type Relay struct {
	s      *Session
	client *ssh.Client
	addr   string      // the relay's own "ip:port" (a token target)
	stop   func() bool // cancels the session-end teardown hook
	once   sync.Once
}

var _ Dialer = (*Relay)(nil)

// ErrRelayNetwork: a relay carries TCP only. UDP cannot be relayed in this
// tranche (the isolation hand-off is TCP-only, RELAIS-SEGMENT.md §7); it is
// refused fail closed rather than silently sent unmetered.
var ErrRelayNetwork = errors.New("egress: only tcp can be relayed")

// defaultRelayHandshake bounds the SSH handshake.
const defaultRelayHandshake = 15 * time.Second

// RelayConfig describes the client-provided relay (option A). The relay host,
// the account and its authentication, and the expected host key all come from
// the mandate; this package verifies the host key and never runs a command.
type RelayConfig struct {
	// Address is the relay's SSH service, "ip:port". The host must be an IP
	// (names are not resolved) and must itself be a target of the token: the
	// relay is a declared, owned asset like any other.
	Address string
	// User is the client-provided read account on the relay.
	User string
	// Auth is how that account authenticates, built by the caller from the
	// mandate's material (a client-provided key or password). At least one.
	Auth []ssh.AuthMethod
	// HostKey is the relay's expected SSH host key. Required: the connection is
	// refused (fail closed) if the relay presents another key. GHOST never
	// accepts an unverified host key.
	HostKey ssh.PublicKey
	// HandshakeTimeout bounds the SSH handshake (default defaultRelayHandshake).
	HandshakeTimeout time.Duration
}

// OpenRelay establishes the relay over the session. The relay host is reached
// through the session's own confined dial (so it is checked against the token
// and journaled like any destination), then an SSH transport is set up with
// strict host-key verification. The relay is torn down when the session ends.
func (s *Session) OpenRelay(ctx context.Context, rc RelayConfig) (*Relay, error) {
	if rc.User == "" {
		return nil, errors.New("egress: relay needs a user")
	}
	if len(rc.Auth) == 0 {
		return nil, errors.New("egress: relay needs an authentication method")
	}
	if rc.HostKey == nil {
		return nil, errors.New("egress: relay needs the expected host key (GHOST never accepts an unverified host key)")
	}
	timeout := rc.HandshakeTimeout
	if timeout <= 0 {
		timeout = defaultRelayHandshake
	}
	// The relay is itself a target of the token: reaching it is confined and
	// journaled exactly like any other destination.
	conn, err := s.DialContext(ctx, "tcp", rc.Address)
	if err != nil {
		return nil, err
	}
	// Journal the relay establishment before the handshake (journal first); if
	// it cannot be recorded, the relay is not established.
	if err := s.journal(ctx, "egress.relay.open", map[string]string{"relay": rc.Address, "user": rc.User}); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("%w: journaling: %v", ErrDenied, err)
	}
	cfg := pqtls.SSH(&ssh.ClientConfig{
		User:              rc.User,
		Auth:              rc.Auth,
		HostKeyCallback:   ssh.FixedHostKey(rc.HostKey),
		HostKeyAlgorithms: []string{rc.HostKey.Type()},
		Timeout:           timeout,
	})
	// Bound the handshake; a session end closes conn under it and aborts it.
	_ = conn.SetDeadline(time.Now().Add(timeout))
	cc, chans, reqs, err := ssh.NewClientConn(conn, rc.Address, cfg)
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("egress: relay handshake with %s: %w", rc.Address, err)
	}
	_ = conn.SetDeadline(time.Time{})
	client := ssh.NewClient(cc, chans, reqs)
	r := &Relay{s: s, client: client, addr: rc.Address}
	// Ephemeral: tear the relay down when the session ends, however it ends.
	r.stop = context.AfterFunc(s.ctx, func() { _ = client.Close() })
	return r, nil
}

// DialContext opens a connection to a final target through the relay. The
// target passes the same gate a direct dial would, then a direct-tcpip channel
// is opened to it. TCP only.
func (r *Relay) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	s := r.s
	if err := s.live(ctx); err != nil {
		return nil, s.refuse(ctx, network, address, err)
	}
	switch network {
	case "tcp", "tcp4", "tcp6":
	default:
		return nil, s.deny(ctx, network, address, fmt.Errorf("%w (network %q)", ErrRelayNetwork, network))
	}
	host, portStr, err := net.SplitHostPort(address)
	if err != nil {
		return nil, s.deny(ctx, network, address, fmt.Errorf("unparsable destination %q", address))
	}
	ip, err := netip.ParseAddr(host)
	if err != nil || ip.Zone() != "" {
		return nil, s.deny(ctx, network, address, errors.New("destination is not an IP address (names are not resolved)"))
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return nil, s.deny(ctx, network, address, fmt.Errorf("invalid port %q", portStr))
	}
	// The final target passes exactly the gate a direct dial would: the relay
	// reaches nothing outside the token and shares the token's rate budget.
	if err := s.gate(ctx, "egress.relay.connect", "tcp", address, "tcp", ip.Unmap(), port, map[string]string{"relay": r.addr}); err != nil {
		return nil, err
	}
	// Open a direct-tcpip channel through the relay to the final target. Only
	// connection forwarding: no command is run on the relay.
	type result struct {
		conn net.Conn
		err  error
	}
	done := make(chan result, 1)
	go func() {
		c, e := r.client.Dial("tcp", address)
		done <- result{c, e}
	}()
	select {
	case <-s.ctx.Done():
		go func() {
			if res := <-done; res.conn != nil {
				_ = res.conn.Close()
			}
		}()
		return nil, ErrSessionEnded
	case <-ctx.Done():
		go func() {
			if res := <-done; res.conn != nil {
				_ = res.conn.Close()
			}
		}()
		return nil, ctx.Err()
	case res := <-done:
		if res.err != nil {
			return nil, fmt.Errorf("egress: relay dial to %s: %w", address, res.err)
		}
		// Metered and closed on session end, like a direct connection.
		return s.register(res.conn, false)
	}
}

// Close tears the relay down. Idempotent; also done automatically when the
// session ends.
func (r *Relay) Close() {
	r.once.Do(func() {
		if r.stop != nil {
			r.stop()
		}
		_ = r.client.Close()
	})
}
