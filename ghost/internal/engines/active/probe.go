// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package active

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/SamGhosted/SENTINEL/ghost/internal/egress"
)

// dialer is the part of *egress.Session the probe uses. The engine has no
// other way to reach the network: every address:port pair it connects to
// came from the token (never from the engine's own resolution), and every
// connection is opened through it.
type dialer interface {
	DialContext(ctx context.Context, network, address string) (net.Conn, error)
}

// errFatal marks errors that must stop the whole execution: the egress
// controller refused or ended the session (kill switch, token expiry,
// mandate suspended), the connection budget is spent, or the context ended.
// Anything else (connection refused, timeout, no HTTP response) is an
// observation about the service, not a reason to stop (internal/engines/cbom
// draws the same line).
var errFatal = errors.New("active: execution stopped")

func fatal(ctx context.Context, err error) bool {
	return ctx.Err() != nil || errors.Is(err, egress.ErrDenied) || errors.Is(err, egress.ErrSessionEnded) ||
		errors.Is(err, egress.ErrRateExceeded) || errors.Is(err, egress.ErrTokenReused) ||
		errors.Is(err, egress.ErrTokenInvalid) ||
		// The engine never closes a connection before it is done with it: a
		// closed connection means the egress session cut it (kill switch,
		// expiry), not that the service went quiet.
		errors.Is(err, net.ErrClosed)
}

// userAgent identifies the engine. It carries no mandate or campaign
// identifier (those are not for the open network): deconfliction relies on
// the campaign notification (§12.1), not on this string.
const userAgent = "ghost-active-audit/0.1 (authorized security assessment engine)"

// maxHeaderField bounds a response header value copied into the evidence: it
// comes from the target, which the engine never trusts.
const maxHeaderField = 120

type prober struct {
	d                               dialer
	pace                            func(context.Context) error // safe for concurrent use
	connectTimeout, responseTimeout time.Duration
	budget                          int // connections still allowed in this execution
	now                             func() time.Time
	deadline                        time.Time // zero means none
	scheme, host                    string
}

// sweep confirms every path on every address and port, evenly paced, one
// connection at a time. The first fatal error stops the whole run and is
// returned; no partial evidence is produced (fail closed, like
// internal/engines/discovery and internal/engines/cbom). An ordinary failure
// (connection refused, timeout, no HTTP response) is recorded as such and the
// run continues: this engine confirms exposure, it does not need every path
// to answer to report honestly on the ones that did.
func (p *prober) sweep(ctx context.Context, addrs []netip.Addr, ports []int, paths []string) ([]AddressResult, Stats, error) {
	var st Stats
	st.Addresses = len(addrs)
	var out []AddressResult
	for _, a := range addrs {
		addr := a.String()
		for _, port := range ports {
			ar := AddressResult{Address: addr, Port: port}
			// The witness first: a path that cannot exist. If it answers 2xx,
			// a declared path answering with the same headers proves nothing.
			w, err := p.fetch(ctx, addr, port, witnessPath())
			if err != nil {
				return nil, Stats{}, err
			}
			st.Attempts++
			ar.Witness = &w
			for _, path := range paths {
				res, err := p.fetch(ctx, addr, port, path)
				if err != nil {
					return nil, Stats{}, err
				}
				st.Attempts++
				if res.Reachable {
					st.Responded++
				}
				res.SameAsWitness = sameAsWitness(res, w)
				if res.Status >= 200 && res.Status < 300 && !res.SameAsWitness {
					st.Exposed++
				}
				ar.Paths = append(ar.Paths, res)
			}
			out = append(out, ar)
		}
	}
	return out, st, nil
}

// fetch confirms one path: one TCP connection (TLS-wrapped for "https"), one
// minimal GET request, and the status line and headers of the response. The
// response body is never read: confirming exposure needs only the status and
// headers, and reading the body would mean copying whatever the path
// actually holds (possibly a real secret) into the evidence store, which §13
// and the data-minimisation rule of CLAUDE.md both argue against. The
// connection is closed as soon as the headers are parsed; nothing is ever
// sent beyond one fixed, read-only request line.
func (p *prober) fetch(ctx context.Context, addr string, port int, path string) (PathResult, error) {
	res := PathResult{Path: path}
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

	var rw io.ReadWriter = conn
	if p.scheme == schemeHTTPS {
		tc := tls.Client(conn, &tls.Config{
			ServerName: sniName(p.host),
			// #nosec G402 -- confirming whether the path answers is the
			// point, whatever the certificate's trust; nothing sensitive is
			// sent over this connection, and the finding never claims
			// anything about the certificate.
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

	reqLine := "GET " + path + " HTTP/1.1\r\n" +
		"Host: " + p.host + "\r\n" +
		"User-Agent: " + userAgent + "\r\n" +
		"Accept: */*\r\n" +
		"Connection: close\r\n\r\n"
	if _, err := rw.Write([]byte(reqLine)); err != nil {
		if fatal(ctx, err) {
			return res, fmt.Errorf("%w: %v", errFatal, err)
		}
		res.Error = oneLine(err.Error())
		return res, nil
	}

	br := bufio.NewReaderSize(rw, 8<<10)
	httpResp, err := http.ReadResponse(br, nil)
	if err != nil {
		if fatal(ctx, err) {
			return res, fmt.Errorf("%w: %v", errFatal, err)
		}
		res.Error = oneLine(err.Error())
		return res, nil
	}
	// The body is intentionally never read (see the function comment); the
	// connection closes (deferred above) right after, so closing the body
	// without reading it triggers no further network activity.
	_ = httpResp.Body.Close()
	res.Reachable = true
	res.Status = httpResp.StatusCode
	res.ContentType = oneLine(httpResp.Header.Get("Content-Type"))
	res.ContentLength = oneLine(httpResp.Header.Get("Content-Length"))
	res.ETag = oneLine(httpResp.Header.Get("ETag"))
	return res, nil
}

// sniName strips an optional ":port" (or brackets, for an IPv6 literal) from
// a Host header value to get the name a TLS ServerName expects.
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

// oneLine bounds and sanitizes a value the target put in a response header:
// control characters (including "\r" and "\n", which would otherwise let a
// hostile header smuggle a second line into the evidence) become a space,
// the result is valid UTF-8, and it is cut to maxHeaderField bytes on a rune
// boundary.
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
	if len(s) <= maxHeaderField {
		return s
	}
	cut := maxHeaderField
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + "…"
}

// witnessPath is a fixed path that no site serves on purpose. Fixed, not
// random, so that two confirmations of the same service give the same
// evidence (§13).
func witnessPath() string { return "/ghost-temoin-inexistant-7f3a9c41e2d8" }

// sameAsWitness reports whether a 2xx answer looks like the witness's own
// 2xx answer: same content type and the same length or ETag. Bodies are
// never read (see fetch), so headers are the comparison.
func sameAsWitness(r, w PathResult) bool {
	ok2xx := func(x PathResult) bool { return x.Status >= 200 && x.Status < 300 }
	if !ok2xx(r) || !ok2xx(w) || r.ContentType != w.ContentType {
		return false
	}
	if r.ETag != "" && r.ETag == w.ETag {
		return true
	}
	return r.ContentLength != "" && r.ContentLength == w.ContentLength
}
