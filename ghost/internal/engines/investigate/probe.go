// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package investigate

import (
	"bufio"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"sort"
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
// else is an observation about the service, not a reason to stop (the active
// and cbom engines draw the same line).
var errFatal = errors.New("investigate: execution stopped")

func fatal(ctx context.Context, err error) bool {
	return ctx.Err() != nil || errors.Is(err, egress.ErrDenied) || errors.Is(err, egress.ErrSessionEnded) ||
		errors.Is(err, egress.ErrRateExceeded) || errors.Is(err, egress.ErrTokenReused) ||
		errors.Is(err, egress.ErrTokenInvalid) ||
		// A closed connection means the egress session cut it (kill switch,
		// expiry), not that the service went quiet: the engine never closes a
		// connection before it is done with it.
		errors.Is(err, net.ErrClosed)
}

// userAgent identifies the engine. It carries no mandate or campaign
// identifier (those are not for the open network): deconfliction relies on the
// campaign notification (§12.1), not on this string.
const userAgent = "ghost-investigate-audit/0.1 (authorized security assessment engine)"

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
	signatures                      []Signature
}

// sweep characterises every path on every address and port, evenly paced, one
// connection at a time. The first fatal error stops the whole run and is
// returned; no partial evidence is produced (fail closed). An ordinary failure
// (connection refused, timeout, no HTTP response) is recorded as such and the
// run continues.
func (p *prober) sweep(ctx context.Context, addrs []netip.Addr, ports []int, paths []string) ([]AddressResult, Stats, error) {
	var st Stats
	st.Addresses = len(addrs)
	var out []AddressResult
	for _, a := range addrs {
		addr := a.String()
		for _, port := range ports {
			ar := AddressResult{Address: addr, Port: port}
			for _, path := range paths {
				res, err := p.fetch(ctx, addr, port, path)
				if err != nil {
					return nil, Stats{}, err
				}
				st.Attempts++
				if res.Reachable {
					st.Responded++
				}
				if len(res.Matched) > 0 {
					st.Matched++
				}
				ar.Paths = append(ar.Paths, res)
			}
			out = append(out, ar)
		}
	}
	return out, st, nil
}

// fetch characterises one path: one TCP connection (TLS-wrapped for "https"),
// one minimal GET request, the status line and headers, and at most
// maxExcerptBytes of the body. The excerpt is matched against the declared
// markers and then discarded: the evidence keeps only the labels that matched,
// a SHA-256 fingerprint of the excerpt, and how many bytes were inspected — never
// the raw bytes. The connection is closed as soon as the excerpt is read.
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
			// #nosec G402 -- characterising what the path exposes is the point,
			// whatever the certificate's trust; nothing sensitive is sent over
			// this connection, and the finding never claims anything about the
			// certificate.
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
	defer func() { _ = httpResp.Body.Close() }()

	// Read at most maxExcerptBytes of the body, match the declared markers,
	// then let the bytes go out of scope. Only the match labels, the
	// fingerprint and the inspected length survive this function.
	excerpt, rerr := io.ReadAll(io.LimitReader(httpResp.Body, maxExcerptBytes))
	if rerr != nil && fatal(ctx, rerr) {
		return res, fmt.Errorf("%w: %v", errFatal, rerr)
	}
	res.Reachable = true
	res.Status = httpResp.StatusCode
	res.ContentType = oneLine(httpResp.Header.Get("Content-Type"))
	res.ContentLength = oneLine(httpResp.Header.Get("Content-Length"))
	res.BytesInspected = len(excerpt)
	if len(excerpt) > 0 {
		sum := sha256.Sum256(excerpt)
		res.ExcerptSHA256 = hex.EncodeToString(sum[:])
	}
	res.Matched = p.match(excerpt)
	if rerr != nil {
		// A non-fatal read error after some bytes: record it without hiding
		// what was already matched.
		res.Error = oneLine(rerr.Error())
	}
	return res, nil
}

// match reports, sorted, the labels of the declared markers found in the
// excerpt. Matching is a case-insensitive literal substring test; the marker
// values and the surrounding bytes are never returned.
func (p *prober) match(excerpt []byte) []string {
	if len(excerpt) == 0 || len(p.signatures) == 0 {
		return nil
	}
	hay := strings.ToLower(string(excerpt))
	var out []string
	for _, s := range p.signatures {
		if strings.Contains(hay, strings.ToLower(s.Marker)) {
			out = append(out, s.Label)
		}
	}
	if len(out) == 0 {
		return nil
	}
	sort.Strings(out)
	return out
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

// oneLine bounds and sanitises a value the target put in a response header:
// control characters (including "\r" and "\n") become a space, the result is
// valid UTF-8, and it is cut to maxHeaderField bytes on a rune boundary.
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
