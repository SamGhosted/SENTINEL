// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package detectcheck

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/SamGhosted/SENTINEL/ghost/internal/egress"
)

// dialer is the part of *egress.Session the probe uses. Every address:port
// pair it connects to came from the token, and every connection is opened
// through it (the engine has no other way to reach the network).
type dialer interface {
	DialContext(ctx context.Context, network, address string) (net.Conn, error)
}

// errFatal marks errors that must stop the whole execution (egress refused or
// ended the session, the budget is spent, or the context ended). Anything
// else is an observation about the service, not a reason to stop.
var errFatal = errors.New("detectcheck: execution stopped")

func fatal(ctx context.Context, err error) bool {
	return ctx.Err() != nil || errors.Is(err, egress.ErrDenied) || errors.Is(err, egress.ErrSessionEnded) ||
		errors.Is(err, egress.ErrRateExceeded) || errors.Is(err, egress.ErrTokenReused) ||
		errors.Is(err, egress.ErrTokenInvalid) ||
		// A closed connection means the egress session cut it (kill switch,
		// expiry), not that the service went quiet.
		errors.Is(err, net.ErrClosed)
}

// userAgent identifies the engine. It carries no mandate, campaign or
// technique identifier (those are not for the open network): deconfliction
// relies on the campaign notification (§12.1), not on this string.
const userAgent = "ghost-detectcheck-audit/0.1 (authorized security assessment engine)"

// maxErrorField bounds an error text copied into the evidence.
const maxErrorField = 120

type prober struct {
	d                               dialer
	pace                            func(context.Context) error // safe for concurrent use
	connectTimeout, responseTimeout time.Duration
	budget                          int // connections still allowed in this execution
	now                             func() time.Time
	deadline                        time.Time // zero means none
	scheme, host                    string
}

// replay sends one benign request per declared technique on every address and
// port, evenly paced, one connection at a time. The first fatal error stops
// the whole run and is returned; no partial evidence is produced (fail
// closed). An ordinary failure (connection refused, timeout, no HTTP
// response) is recorded as such and the run continues.
func (p *prober) replay(ctx context.Context, addrs []netip.Addr, ports []int, techs []Technique) ([]AddressResult, Stats, error) {
	var st Stats
	st.Addresses = len(addrs)
	var out []AddressResult
	for _, a := range addrs {
		addr := a.String()
		for _, port := range ports {
			ar := AddressResult{Address: addr, Port: port}
			for _, t := range techs {
				res, err := p.send(ctx, addr, port, t)
				if err != nil {
					return nil, Stats{}, err
				}
				st.Attempts++
				if res.Emitted {
					st.Emitted++
				}
				if res.Status != 0 {
					st.Responded++
				}
				ar.Techniques = append(ar.Techniques, res)
			}
			out = append(out, ar)
		}
	}
	return out, st, nil
}

// send replays one technique: one TCP connection (TLS-wrapped for "https"),
// one fixed-form GET, then the status line and headers are parsed and the
// connection is closed. The response body is never read; only the status code
// is kept. ReplayedAt is the injected clock at the moment the request was
// written, so the client's SOC can line it up with its own logs.
func (p *prober) send(ctx context.Context, addr string, port int, t Technique) (TechniqueResult, error) {
	res := TechniqueResult{AttckID: t.AttckID, Path: t.Path}
	if p.budget <= 0 {
		return res, fmt.Errorf("%w: connection budget exhausted", errFatal)
	}
	p.budget--
	if err := p.pace(ctx); err != nil {
		return res, fmt.Errorf("%w: %v", errFatal, err)
	}
	if !p.deadline.IsZero() && !p.now().Before(p.deadline) {
		return res, fmt.Errorf("%w: token deadline reached", errFatal)
	}

	dctx, cancel := context.WithTimeout(ctx, p.connectTimeout)
	defer cancel()
	conn, err := p.d.DialContext(dctx, "tcp", net.JoinHostPort(addr, strconv.Itoa(port)))
	if err != nil {
		if fatal(ctx, err) {
			return res, fmt.Errorf("%w: %v", errFatal, err)
		}
		res.Error = oneLine(err.Error())
		return res, nil
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(p.connectTimeout + p.responseTimeout))

	var rw net.Conn = conn
	if p.scheme == schemeHTTPS {
		tc := tls.Client(conn, &tls.Config{
			ServerName: sniName(p.host),
			// #nosec G402 -- the replay only needs the request to reach the
			// service and leave a trace, whatever the certificate's trust;
			// nothing sensitive is sent over this connection and the evidence
			// never claims anything about the certificate.
			InsecureSkipVerify: true,
		})
		if err := tc.HandshakeContext(ctx); err != nil {
			if fatal(ctx, err) {
				return res, fmt.Errorf("%w: %v", errFatal, err)
			}
			res.Error = oneLine(err.Error())
			return res, nil
		}
		rw = tc
	}

	reqLine := "GET " + t.Path + " HTTP/1.1\r\n" +
		"Host: " + p.host + "\r\n" +
		"User-Agent: " + userAgent + "\r\n" +
		"Accept: */*\r\n" +
		"Connection: close\r\n\r\n"
	at := p.now().UTC()
	if _, err := rw.Write([]byte(reqLine)); err != nil {
		if fatal(ctx, err) {
			return res, fmt.Errorf("%w: %v", errFatal, err)
		}
		res.Error = oneLine(err.Error())
		return res, nil
	}
	res.Emitted = true
	res.ReplayedAt = at.Format(time.RFC3339)

	httpResp, err := http.ReadResponse(bufio.NewReaderSize(rw, 8<<10), nil)
	if err != nil {
		if fatal(ctx, err) {
			return res, fmt.Errorf("%w: %v", errFatal, err)
		}
		res.Error = oneLine(err.Error())
		return res, nil
	}
	// The body is deliberately left unread: closing the connection discards
	// it. The status line is the only thing kept.
	res.Status = httpResp.StatusCode
	_ = httpResp.Body.Close()
	return res, nil
}

// sniName strips an optional ":port" (or brackets, for an IPv6 literal) from a
// Host header value to get the name a TLS ServerName expects.
func sniName(host string) string {
	if strings.HasPrefix(host, "[") {
		if i := strings.Index(host, "]"); i >= 0 {
			return host[1:i]
		}
		return host
	}
	if i := strings.LastIndex(host, ":"); i >= 0 {
		if _, err := strconv.Atoi(host[i+1:]); err == nil {
			return host[:i]
		}
	}
	return host
}

// oneLine bounds and sanitises an error text that may echo target-supplied
// bytes: control characters become a space or are dropped, the result is
// valid UTF-8, and it is cut to maxErrorField bytes on a rune boundary.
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
	if len(s) <= maxErrorField {
		return s
	}
	cut := maxErrorField
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + "…"
}
