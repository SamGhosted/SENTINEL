// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package egress

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"

	"github.com/SamGhosted/SENTINEL/ghost/internal/audit"
	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
)

// Dialer is what an engine needs from an egress session: connections, and the
// end of the session. *Session implements it; so does the proxy an isolated
// engine process uses (internal/isolation), whose connections are sockets
// the parent opened through a real Session and handed over.
type Dialer interface {
	DialContext(ctx context.Context, network, address string) (net.Conn, error)
	Close()
}

// Opener binds an execution token to a session an engine dials through.
// *Controller implements it. An engine holds an Opener, never a Controller,
// so that the same engine code runs in the host process (tests) or behind a
// process boundary (isolation, docs/ghost/ISOLATION.md).
type Opener interface {
	OpenDialer(ctx context.Context, tok model.ExecutionToken) (Dialer, error)
}

var (
	_ Dialer = (*Session)(nil)
	_ Opener = (*Controller)(nil)
)

// OpenDialer is Open, seen through the Dialer interface.
func (c *Controller) OpenDialer(ctx context.Context, tok model.ExecutionToken) (Dialer, error) {
	s, err := c.Open(ctx, tok)
	if err != nil {
		return nil, err
	}
	return s, nil
}

// Journal records ev in the ledger the controller journals to, stamping the
// time from the controller's clock when ev has none. The engine runner of
// internal/isolation uses it so that its events share the ledger, and the
// fail-closed behaviour, of the egress events. A failure must stop what the
// event announces.
func (c *Controller) Journal(ctx context.Context, ev audit.Event) error {
	if ev.Time.IsZero() {
		ev.Time = c.cfg.Clock.Now()
	}
	return c.cfg.Journal(ctx, ev)
}

// Done is closed when the session ends, however it ends (closed, token
// expired, kill switch, mandate stopped, execution retired).
func (s *Session) Done() <-chan struct{} { return s.ctx.Done() }

// ErrHandoffNetwork: only TCP sockets are handed over.
var ErrHandoffNetwork = errors.New("egress: only tcp connections can be handed over")

// DialHandoff connects exactly as DialContext does (same token checks, same
// address check at connection time, same journaling) and returns the
// connected socket as a file descriptor instead of a net.Conn. The session
// keeps no reference to it: the caller owns the only descriptor, and it is
// meant to be sent to an engine process that has no network of its own.
//
// Since the session no longer holds the socket, it can neither close it when
// the session ends nor count its bytes, and it cannot meter datagrams: the
// caller must end the process holding the descriptor when Done is closed, and
// only TCP is handed over (ErrHandoffNetwork), so that UDP can never bypass
// the rate limit.
func (s *Session) DialHandoff(ctx context.Context, network, address string) (*os.File, error) {
	switch network {
	case "tcp", "tcp4", "tcp6":
	default:
		return nil, s.deny(ctx, network, address, fmt.Errorf("%w (network %q)", ErrHandoffNetwork, network))
	}
	conn, err := s.DialContext(ctx, network, address)
	if err != nil {
		return nil, err
	}
	tc, ok := conn.(*trackedConn)
	if !ok {
		_ = conn.Close()
		return nil, errors.New("egress: unexpected connection type")
	}
	tcp, ok := tc.Conn.(*net.TCPConn)
	if !ok {
		_ = tc.Close()
		return nil, errors.New("egress: not a tcp connection")
	}
	f, err := tcp.File() // a duplicate: the original is closed below
	_ = tc.Close()       // forgets the connection; the duplicate keeps the socket
	if err != nil {
		return nil, fmt.Errorf("egress: handing over the connection: %w", err)
	}
	// The session may have ended while the descriptor was duplicated.
	select {
	case <-s.ctx.Done():
		_ = f.Close()
		return nil, ErrSessionEnded
	default:
	}
	return f, nil
}
