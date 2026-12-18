// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package webcheck

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"github.com/SamGhosted/SENTINEL/ghost/internal/webtech"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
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
// observation about the service, not a reason to stop.
var errFatal = errors.New("webcheck: execution stopped")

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
const userAgent = "ghost-webcheck-audit/0.1 (authorized security assessment engine)"

// maxHeaderField bounds a value copied from the target into the evidence.
const maxHeaderField = 120

type prober struct {
	d                               dialer
	pace                            func(context.Context) error // safe for concurrent use
	connectTimeout, responseTimeout time.Duration
	budget                          int // connections still allowed in this execution
	now                             func() time.Time
	deadline                        time.Time // zero means none
	scheme, host, witness           string
}

// response is what one request produced, reduced to what the analysis reads.
// The body is bounded by maxBody, held only for the duration of the call, and
// never copied into the evidence.
type response struct {
	reachable bool
	status    int
	header    http.Header
	body      []byte
	err       string
	// elapsed is the wall-clock time the request took, for the time-based
	// SQL-injection check (E27). Measured with the real clock, not the
	// injected one, so a test's fake dialer can simulate a server delay.
	elapsed time.Duration
}

// sweep runs every declared check on every address and port, evenly paced,
// one connection at a time. The first fatal error stops the whole run and is
// returned; no partial evidence is produced (fail closed). An ordinary
// failure (refused, timeout, no HTTP response) is recorded as such and the
// run continues.
func (p *prober) sweep(ctx context.Context, addrs []netip.Addr, ports []int, cs checks) ([]AddressResult, Stats, error) {
	var st Stats
	st.Addresses = len(addrs)
	var out []AddressResult
	for _, a := range addrs {
		addr := a.String()
		for _, port := range ports {
			ar := AddressResult{Address: addr, Port: port,
				Pages: []PageResult{}, Redirects: []RedirectResult{}, Reflections: []ReflectionResult{}, Errors: []ErrorResult{}, SQLTimes: []SQLTimeResult{}}
			do := func(requestTarget string) (response, error) {
				r, err := p.fetch(ctx, addr, port, requestTarget)
				if err != nil {
					return r, err
				}
				st.Attempts++
				if r.reachable {
					st.Responded++
				}
				return r, nil
			}
			for _, path := range cs.paths {
				r, err := do(path)
				if err != nil {
					return nil, Stats{}, err
				}
				pr := PageResult{Path: path, Reachable: r.reachable, Status: r.status, Error: r.err, MissingHeaders: []string{}}
				if r.reachable {
					pr.ContentType = oneLine(r.header.Get("Content-Type"))
					pr.Tech = webtech.Identify(path, r.status, r.header, r.body)
					if r.status >= 200 && r.status < 300 {
						pr.MissingHeaders = missingHeaders(r.header, p.scheme == schemeHTTPS)
						pr.DirectoryListing = dirListing(r.body)
					}
				}
				st.Defects += len(pr.MissingHeaders)
				if pr.DirectoryListing {
					st.Defects++
				}
				ar.Pages = append(ar.Pages, pr)
			}
			for _, t := range cs.redirects {
				r, err := do(t.path + "?" + t.param + "=" + url.QueryEscape("https://"+p.witness+"/ghost"))
				if err != nil {
					return nil, Stats{}, err
				}
				rr := RedirectResult{Path: t.path, Param: t.param, Reachable: r.reachable, Status: r.status, Error: r.err}
				if r.reachable {
					if h := redirectHost(r.status, r.header.Get("Location")); h != "" {
						rr.LocationHost = oneLine(h)
						rr.RedirectsToWitness = h == p.witness
					}
				}
				if rr.RedirectsToWitness {
					st.Defects++
				}
				ar.Redirects = append(ar.Redirects, rr)
			}
			for _, t := range cs.reflects {
				r, err := do(t.path + "?" + t.param + "=" + markerWire)
				if err != nil {
					return nil, Stats{}, err
				}
				fr := ReflectionResult{Path: t.path, Param: t.param, Reachable: r.reachable, Status: r.status, Error: r.err}
				if r.reachable {
					fr.ContentType = oneLine(r.header.Get("Content-Type"))
					fr.Reflected, fr.Unencoded, fr.HTML = reflection(r.header.Get("Content-Type"), r.body)
				}
				if fr.Unencoded {
					st.Defects++
				}
				ar.Reflections = append(ar.Reflections, fr)
			}
			for _, t := range cs.errs {
				r, err := do(t.path + "?" + t.param + "=" + errorWire)
				if err != nil {
					return nil, Stats{}, err
				}
				er := ErrorResult{Path: t.path, Param: t.param, Reachable: r.reachable, Status: r.status, Error: r.err, Signatures: []string{}}
				if r.reachable {
					er.Signatures = errorSignatures(r.body)
				}
				if len(er.Signatures) > 0 {
					st.Defects++
				}
				ar.Errors = append(ar.Errors, er)
			}
			for _, t := range cs.sqltimes {
				sr := SQLTimeResult{Path: t.path, Param: t.param, DelaySeconds: sqlDelaySeconds}
				// Plain, delayed, plain again: the baseline is the slower of
				// the two plain requests, so ordinary load or a slow first hit
				// does not look like an injection.
				r1, err := do(t.path + "?" + t.param + "=" + sqlPlainWire)
				if err != nil {
					return nil, Stats{}, err
				}
				rd, err := do(t.path + "?" + t.param + "=" + sqlSleepWire)
				if err != nil {
					return nil, Stats{}, err
				}
				r2, err := do(t.path + "?" + t.param + "=" + sqlPlainWire)
				if err != nil {
					return nil, Stats{}, err
				}
				sr.Reachable = rd.reachable
				if rd.err != "" {
					sr.Error = rd.err
				}
				base := r1.elapsed
				if r2.elapsed > base {
					base = r2.elapsed
				}
				sr.BaselineMs = base.Milliseconds()
				sr.DelayedMs = rd.elapsed.Milliseconds()
				// Confirmed when the delayed request took at least the pause
				// longer than the baseline (a margin absorbs jitter), and the
				// baseline itself stayed well under the pause.
				if rd.reachable && sqlConfirmed(base, rd.elapsed, time.Duration(sqlDelaySeconds)*time.Second) {
					sr.Confirmed = true
					st.Defects++
				}
				ar.SQLTimes = append(ar.SQLTimes, sr)
			}
			out = append(out, ar)
		}
	}
	return out, st, nil
}

const (
	// sqlDelaySeconds is the pause a time-based SQL-injection proof asks the
	// database for: long enough to tell from jitter, short enough to stay
	// harmless. Bounded by the token's own deadline like any request.
	sqlDelaySeconds = 3
	// sqlPlainWire is an inert value; sqlSleepWire asks several engines to
	// pause sqlDelaySeconds (MySQL SLEEP, PostgreSQL pg_sleep, MSSQL
	// WAITFOR). It reads and changes nothing. URL-encoded for the wire.
	sqlPlainWire = "1"
	sqlSleepWire = "1%27%20AND%20SLEEP(3)--%20-" // #nosec G101 -- not a credential: a label, a probe pattern or a file path
)

// sqlConfirmed reports whether a time-based SQL injection is proven: the
// delayed request was slower than the baseline by at least the pause (minus
// a quarter for jitter), and the baseline itself stayed well under the
// pause, so a merely slow server is not mistaken for an injection.
func sqlConfirmed(baseline, delayed, pause time.Duration) bool {
	return delayed-baseline >= pause-pause/4 && baseline < pause/2
}

// fetch makes one idempotent GET: one TCP connection (TLS-wrapped for
// "https"), one fixed request with no body and no credentials, the status
// line and headers, then at most maxBody bytes of body for the analysis. A
// redirect is never followed. The connection is closed right after.
// requestTarget was built from validated components only (path characters,
// parameter name, a fixed value), so it is written to the wire with no
// escaping and no risk of request-line or header injection.
func (p *prober) fetch(ctx context.Context, addr string, port int, requestTarget string) (response, error) {
	var res response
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

	start := time.Now()
	dctx, cancel := context.WithTimeout(ctx, p.connectTimeout)
	defer cancel()
	conn, err := p.d.DialContext(dctx, "tcp", net.JoinHostPort(addr, strconv.Itoa(port)))
	if err != nil {
		if fatal(ctx, err) {
			return res, fmt.Errorf("%w: %v", errFatal, err)
		}
		res.err = oneLine(err.Error())
		return res, nil
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(p.connectTimeout + p.responseTimeout))

	var rw io.ReadWriter = conn
	if p.scheme == schemeHTTPS {
		tc := tls.Client(conn, &tls.Config{
			ServerName: sniName(p.host),
			// #nosec G402 -- reviewing the response is the point, whatever the
			// certificate's trust; nothing sensitive is sent over this
			// connection (a fixed GET, no credentials), and no finding claims
			// anything about the certificate (that is the cbom engine's job).
			InsecureSkipVerify: true,
		})
		if err := tc.HandshakeContext(ctx); err != nil {
			if fatal(ctx, err) {
				return res, fmt.Errorf("%w: %v", errFatal, err)
			}
			res.err = oneLine(err.Error())
			return res, nil
		}
		rw = tc
	}

	reqLine := "GET " + requestTarget + " HTTP/1.1\r\n" +
		"Host: " + p.host + "\r\n" +
		"User-Agent: " + userAgent + "\r\n" +
		"Accept: text/html,*/*;q=0.5\r\n" +
		"Connection: close\r\n\r\n"
	if _, err := rw.Write([]byte(reqLine)); err != nil {
		if fatal(ctx, err) {
			return res, fmt.Errorf("%w: %v", errFatal, err)
		}
		res.err = oneLine(err.Error())
		return res, nil
	}

	br := bufio.NewReaderSize(rw, 8<<10)
	httpResp, err := http.ReadResponse(br, nil)
	if err != nil {
		if fatal(ctx, err) {
			return res, fmt.Errorf("%w: %v", errFatal, err)
		}
		res.err = oneLine(err.Error())
		return res, nil
	}
	defer func() { _ = httpResp.Body.Close() }()
	// A body that fails halfway is not an error of the observation: what was
	// read is what the analysis gets (the egress cut is caught by fatal).
	body, rerr := io.ReadAll(io.LimitReader(httpResp.Body, maxBody))
	if rerr != nil && fatal(ctx, rerr) {
		return res, fmt.Errorf("%w: %v", errFatal, rerr)
	}
	res.reachable = true
	res.status = httpResp.StatusCode
	res.header = httpResp.Header
	res.body = body
	res.elapsed = time.Since(start)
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

// oneLine bounds and sanitizes a value that came from the target: control
// characters (including "\r" and "\n", which would otherwise let a hostile
// value smuggle a second line into the evidence) become a space or vanish,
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
