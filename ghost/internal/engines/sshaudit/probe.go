// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package sshaudit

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

// dialer is the part of *egress.Session the probe uses. The engine has no
// other way to reach the network: every address:port pair it connects to
// came from the token, and every connection is opened through it.
type dialer interface {
	DialContext(ctx context.Context, network, address string) (net.Conn, error)
}

// errFatal marks errors that must stop the whole execution: the egress
// controller refused or ended the session, the budget is spent, the token
// deadline is reached or the context ended. Anything else (refused port,
// timeout, no SSH banner, a malformed message) is an observation about the
// service.
var errFatal = errors.New("sshaudit: execution stopped")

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

// sweep audits every port of every address, evenly paced, one connection at
// a time. The first fatal error stops the run and is returned; no partial
// evidence is produced (fail closed).
func (p *prober) sweep(ctx context.Context, addrs []netip.Addr, ports []int) ([]Host, Stats, error) {
	st := Stats{Addresses: len(addrs), PortsPerAddress: len(ports)}
	var hosts []Host
	for _, ip := range addrs {
		h := Host{Address: ip.String()}
		for _, port := range ports {
			state, svc, err := p.probe(ctx, ip, port)
			if err != nil {
				return nil, Stats{}, err
			}
			st.Attempts++
			switch state {
			case stateOpen:
				if svc.Identified {
					st.Identified++
				}
				if svc.KexInitRead {
					st.KexRead++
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

// probe connects once, through the egress session, and attempts the SSH
// version exchange then one key-exchange negotiation (RFC 4253 §4.2, §7.1).
// Nothing beyond SSH_MSG_KEXINIT is ever sent or read: no cipher, no
// authentication, no application data.
func (p *prober) probe(ctx context.Context, ip netip.Addr, port int) (portState, Service, error) {
	if err := p.pace(ctx); err != nil {
		return 0, Service{}, fmt.Errorf("%w: %w", errFatal, err)
	}
	if p.budget <= 0 {
		return 0, Service{}, fmt.Errorf("%w: connection budget exhausted", errFatal)
	}
	p.budget--
	if !p.deadline.IsZero() && !p.now().Before(p.deadline) {
		return 0, Service{}, fmt.Errorf("%w: token deadline reached", errFatal)
	}
	dctx, cancel := context.WithTimeout(ctx, p.connectTimeout)
	defer cancel()
	conn, err := p.d.DialContext(dctx, "tcp", net.JoinHostPort(ip.String(), strconv.Itoa(port)))
	if err != nil {
		if fatal(ctx, err) {
			return 0, Service{}, fmt.Errorf("%w: %w", errFatal, err)
		}
		if errors.Is(err, syscall.ECONNREFUSED) {
			return stateClosed, Service{}, nil
		}
		return stateNoResponse, Service{}, nil
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(p.connectTimeout + p.readTimeout))

	svc := Service{Port: port, Protocol: "tcp"}
	line, err := readIdentification(conn)
	if err != nil {
		if fatal(ctx, err) {
			return 0, Service{}, fmt.Errorf("%w: %w", errFatal, err)
		}
		svc.Note = "no SSH identification line received: " + oneLine(err.Error())
		return stateOpen, svc, nil
	}
	svc.Identified = true
	svc.VersionBanner = oneLine(line)
	svc.ProtocolVersion, svc.SoftwareVersion = parseIdent(line)

	if err := writeIdentification(conn); err != nil {
		if fatal(ctx, err) {
			return 0, Service{}, fmt.Errorf("%w: %w", errFatal, err)
		}
		svc.Note = "could not send the engine's own identification: " + oneLine(err.Error())
		return stateOpen, svc, nil
	}
	if err := writeKexInit(conn, clientKexInit); err != nil {
		if fatal(ctx, err) {
			return 0, Service{}, fmt.Errorf("%w: %w", errFatal, err)
		}
		svc.Note = "could not send the engine's own key-exchange proposal: " + oneLine(err.Error())
		return stateOpen, svc, nil
	}
	k, err := readKexInit(conn)
	if err != nil {
		if fatal(ctx, err) {
			return 0, Service{}, fmt.Errorf("%w: %w", errFatal, err)
		}
		svc.Note = "no key-exchange reply read: " + oneLine(err.Error())
		return stateOpen, svc, nil
	}
	svc.KexInitRead = true
	svc.KexAlgorithms = k.KexAlgorithms
	svc.ServerHostKeyAlgorithms = k.ServerHostKeyAlgorithms
	svc.EncryptionAlgorithmsClientToServer = k.EncryptionAlgorithmsClientToServer
	svc.EncryptionAlgorithmsServerToClient = k.EncryptionAlgorithmsServerToClient
	svc.MacAlgorithmsClientToServer = k.MacAlgorithmsClientToServer
	svc.MacAlgorithmsServerToClient = k.MacAlgorithmsServerToClient
	svc.CompressionAlgorithmsClientToServer = k.CompressionAlgorithmsClientToServer
	svc.CompressionAlgorithmsServerToClient = k.CompressionAlgorithmsServerToClient
	return stateOpen, svc, nil
}

// parseIdent splits "SSH-protoversion-softwareversion [comments]" (RFC 4253
// §4.2). An identification line that does not fit the pattern yields empty
// strings: the banner itself is kept regardless.
func parseIdent(line string) (protoVersion, softwareVersion string) {
	rest := strings.TrimPrefix(line, "SSH-")
	proto, tail, ok := strings.Cut(rest, "-")
	if !ok {
		return "", ""
	}
	sw := tail
	if i := strings.IndexByte(tail, ' '); i >= 0 {
		sw = tail[:i]
	}
	return oneLine(proto), oneLine(sw)
}

// oneLine bounds and sanitizes a value the target put in a banner: control
// characters are removed or become a space, the result is valid UTF-8, cut
// to maxField bytes on a rune boundary.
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
