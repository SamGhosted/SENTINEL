// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package smbaudit

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/SamGhosted/SENTINEL/ghost/internal/egress"
)

// dialer is the part of *egress.Session the probe uses. Every address:port it
// connects to came from the token, and every connection is opened through it.
type dialer interface {
	DialContext(ctx context.Context, network, address string) (net.Conn, error)
}

// errFatal marks errors that must stop the whole execution: the egress
// controller refused or ended the session, the budget is spent, the token
// deadline is reached or the context ended. Anything else (refused port,
// timeout, a malformed message) is an observation about the service.
var errFatal = errors.New("smbaudit: execution stopped")

func fatal(ctx context.Context, err error) bool {
	return ctx.Err() != nil || errors.Is(err, egress.ErrDenied) || errors.Is(err, egress.ErrSessionEnded) ||
		errors.Is(err, egress.ErrRateExceeded) || errors.Is(err, egress.ErrTokenReused) ||
		errors.Is(err, egress.ErrTokenInvalid) ||
		// The engine never closes a connection before it is done with it: a
		// closed connection means the egress session cut it (kill switch,
		// expiry), not that the service went quiet.
		errors.Is(err, net.ErrClosed)
}

// maxField bounds any value copied from the target into the evidence.
const maxField = 120

type prober struct {
	d              dialer
	pace           func(context.Context) error
	connectTimeout time.Duration
	readTimeout    time.Duration
	budget         int // connections still allowed in this execution
	now            func() time.Time
	deadline       time.Time // zero means none
}

type portState int

const (
	stateOpen portState = iota
	stateClosed
	stateNoResponse
)

// sweep audits every port of every address, evenly paced. Each open port costs
// up to two connections (SMB2 then SMB1), one at a time. The first fatal error
// stops the run and is returned; no partial evidence is produced (fail closed).
func (p *prober) sweep(ctx context.Context, addrs []netip.Addr, ports []int) ([]Host, Stats, error) {
	st := Stats{Addresses: len(addrs), PortsPerAddress: len(ports)}
	var hosts []Host
	for _, ip := range addrs {
		h := Host{Address: ip.String()}
		for _, port := range ports {
			state, svc, err := p.probePort(ctx, ip, port, &st)
			if err != nil {
				return nil, Stats{}, err
			}
			switch state {
			case stateOpen:
				if svc.SMB2Negotiated {
					st.SMB2Negotiated++
				}
				if svc.SMB1Responded {
					st.SMB1Responded++
				}
				h.Services = append(h.Services, svc)
			case stateClosed:
				st.Closed++
			default:
				st.NoResponse++
			}
		}
		if len(h.Services) > 0 {
			hosts = append(hosts, h)
		}
	}
	return hosts, st, nil
}

// connect paces, checks the budget and deadline, then opens one connection
// through the egress session. It returns a non-nil conn only for an open port;
// a refused port is stateClosed, a timeout stateNoResponse, and a fatal error
// stops the run.
func (p *prober) connect(ctx context.Context, ip netip.Addr, port int, st *Stats) (net.Conn, portState, error) {
	if err := p.pace(ctx); err != nil {
		return nil, 0, fmt.Errorf("%w: %w", errFatal, err)
	}
	if p.budget <= 0 {
		return nil, 0, fmt.Errorf("%w: connection budget exhausted", errFatal)
	}
	p.budget--
	if !p.deadline.IsZero() && !p.now().Before(p.deadline) {
		return nil, 0, fmt.Errorf("%w: token deadline reached", errFatal)
	}
	st.Connections++
	dctx, cancel := context.WithTimeout(ctx, p.connectTimeout)
	defer cancel()
	conn, err := p.d.DialContext(dctx, "tcp", net.JoinHostPort(ip.String(), strconv.Itoa(port)))
	if err != nil {
		if fatal(ctx, err) {
			return nil, 0, fmt.Errorf("%w: %w", errFatal, err)
		}
		if errors.Is(err, syscall.ECONNREFUSED) {
			return nil, stateClosed, nil
		}
		return nil, stateNoResponse, nil
	}
	return conn, stateOpen, nil
}

// probePort runs the SMB2 negotiation on one connection and, when that
// connection succeeded, the SMB1 negotiation on a second. Nothing beyond the
// pre-authentication NEGOTIATE is ever sent or read.
func (p *prober) probePort(ctx context.Context, ip netip.Addr, port int, st *Stats) (portState, Service, error) {
	conn, state, err := p.connect(ctx, ip, port, st)
	if err != nil {
		return 0, Service{}, err
	}
	if state != stateOpen {
		return state, Service{}, nil
	}
	svc := Service{Port: port, Protocol: "tcp"}
	if err := p.smb2(ctx, conn, &svc); err != nil {
		return 0, Service{}, err
	}

	// SMBv1 reachability: a fresh connection (negotiation is the first message
	// of a connection and cannot be repeated on the SMB2 one).
	c1, s1, err := p.connect(ctx, ip, port, st)
	if err != nil {
		return 0, Service{}, err
	}
	if s1 == stateOpen {
		if err := p.smb1(ctx, c1, &svc); err != nil {
			return 0, Service{}, err
		}
	}
	return stateOpen, svc, nil
}

// smb2 performs one SMB2 NEGOTIATE exchange on conn and records the result in
// svc. A transport error that is fatal stops the run; anything else becomes an
// honest note. conn is closed before returning.
func (p *prober) smb2(ctx context.Context, conn net.Conn, svc *Service) error {
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(p.connectTimeout + p.readTimeout))
	if err := writeDirectTCP(conn, smb2NegotiateRequest()); err != nil {
		if fatal(ctx, err) {
			return fmt.Errorf("%w: %w", errFatal, err)
		}
		svc.Note = note(svc.Note, "could not send the SMB2 NEGOTIATE request: "+oneLine(err.Error()))
		return nil
	}
	msg, err := readDirectTCP(conn)
	if err != nil {
		if fatal(ctx, err) {
			return fmt.Errorf("%w: %w", errFatal, err)
		}
		svc.Note = note(svc.Note, "no SMB2 NEGOTIATE reply read: "+oneLine(err.Error()))
		return nil
	}
	neg, err := parseSMB2Negotiate(msg)
	if err != nil {
		svc.Note = note(svc.Note, oneLine(err.Error()))
		return nil
	}
	svc.SMB2Negotiated = true
	svc.Dialect = dialectName(neg.Dialect)
	svc.SigningEnabled = neg.SigningEnabled
	svc.SigningRequired = neg.SigningRequired
	return nil
}

// smb1 performs one legacy SMB1 SMB_COM_NEGOTIATE exchange on conn and records
// whether the server answered SMBv1. conn is closed before returning.
func (p *prober) smb1(ctx context.Context, conn net.Conn, svc *Service) error {
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(p.connectTimeout + p.readTimeout))
	if err := writeDirectTCP(conn, smb1NegotiateRequest()); err != nil {
		if fatal(ctx, err) {
			return fmt.Errorf("%w: %w", errFatal, err)
		}
		return nil
	}
	msg, err := readDirectTCP(conn)
	if err != nil {
		if fatal(ctx, err) {
			return fmt.Errorf("%w: %w", errFatal, err)
		}
		return nil
	}
	if isSMB1NegotiateResponse(msg) {
		svc.SMB1Responded = true
	}
	return nil
}

// note appends a second observation to an existing note, keeping both.
func note(existing, add string) string {
	if existing == "" {
		return add
	}
	return existing + "; " + add
}

// oneLine bounds and sanitizes a value the target put on the wire: control
// characters are removed or become a space, the result is valid UTF-8, cut to
// maxField bytes on a rune boundary.
func oneLine(s string) string {
	s = strings.Map(func(r rune) rune {
		switch {
		case r == '\r' || r == '\n' || r == '\t':
			return ' '
		case r < 0x20 || r == 0x7f:
			return -1
		default:
			return r
		}
	}, s)
	s = strings.ToValidUTF8(s, "")
	s = strings.TrimSpace(s)
	if len(s) <= maxField {
		return s
	}
	cut := maxField
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + "…"
}
