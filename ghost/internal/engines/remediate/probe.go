// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package remediate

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
var errFatal = errors.New("remediate: execution stopped")

func fatal(ctx context.Context, err error) bool {
	return ctx.Err() != nil || errors.Is(err, egress.ErrDenied) || errors.Is(err, egress.ErrSessionEnded) ||
		errors.Is(err, egress.ErrRateExceeded) || errors.Is(err, egress.ErrTokenReused) ||
		errors.Is(err, egress.ErrTokenInvalid) ||
		// A closed connection means the egress session cut it (kill switch,
		// expiry), not that the service went quiet.
		errors.Is(err, net.ErrClosed)
}

// userAgent identifies the engine. It carries no mandate or campaign
// identifier (those are not for the open network): deconfliction relies on the
// campaign notification (§12.1), not on this string.
const userAgent = "ghost-remediate-audit/0.1 (authorized security assessment engine)"

const (
	// maxHeaderField bounds a response-derived value copied into the evidence.
	maxHeaderField = 120
	// maxStateBytes bounds how much of a verify-path body is fingerprinted.
	maxStateBytes = 1 << 20
	// maxDiscardBytes bounds how much of a change/rollback response body is
	// read (and dropped) before the connection is closed.
	maxDiscardBytes = 64 << 10
)

type prober struct {
	d                               dialer
	pace                            func(context.Context) error // safe for concurrent use
	connectTimeout, responseTimeout time.Duration
	budget                          int // requests still allowed in this execution
	now                             func() time.Time
	deadline                        time.Time // zero means none
	scheme, host                    string
	addr                            string
	port                            int
}

// reply is what one request observed. Never the response body.
type reply struct {
	reachable bool
	status    int
	sha256    string // set only when the body was fingerprinted
	bytes     int
	err       string
}

// runResult is the whole sequence's outcome.
type runResult struct {
	change, rollbackPlan Request
	before, after        State
	changed              bool
	rollbackAttempted    bool
	reason, outcome      string
}

// remediate runs the sequence: state before, change, state after, rollback if
// needed. The first fatal error stops it and is returned; no partial evidence
// is produced (fail closed). An ordinary failure (connection refused, timeout,
// no HTTP response) is an observation and is recorded.
func (p *prober) remediate(ctx context.Context, sp spec) (runResult, error) {
	var r runResult
	if sp.verifyPath != "" {
		rep, err := p.do(ctx, http.MethodGet, sp.verifyPath, "", "", true)
		if err != nil {
			return r, err
		}
		r.before = stateOf(rep)
	}

	rep, err := p.do(ctx, sp.method, sp.endpoint, sp.contentType, sp.changeBody, false)
	if err != nil {
		return r, err
	}
	r.change = requestOf(sp.method, sp.endpoint, sp.changeBody, rep)

	if sp.verifyPath != "" {
		rep, err := p.do(ctx, http.MethodGet, sp.verifyPath, "", "", true)
		if err != nil {
			return r, err
		}
		r.after = stateOf(rep)
		r.changed = r.after.Reachable && (!r.before.Reachable || r.after.Status != r.before.Status || r.after.SHA256 != r.before.SHA256)
	}

	r.rollbackPlan = requestOf(sp.rbMethod, sp.rbEndpoint, sp.rbBody, reply{})
	accepted := r.change.Status >= 200 && r.change.Status < 300
	switch {
	case r.change.Status == 0:
		r.reason = "the change got no answer: its effect is unknown"
	case !accepted:
		r.reason = fmt.Sprintf("the change was not accepted (status %d)", r.change.Status)
	case sp.verifyPath != "" && !r.changed:
		r.reason = "the verification shows the change had no effect"
	}
	r.outcome = OutcomeApplied
	if r.reason == "" {
		return r, nil
	}

	rep, err = p.do(ctx, sp.rbMethod, sp.rbEndpoint, sp.contentType, sp.rbBody, false)
	if err != nil {
		return r, err
	}
	r.rollbackAttempted = true
	r.rollbackPlan = requestOf(sp.rbMethod, sp.rbEndpoint, sp.rbBody, rep)
	r.outcome = OutcomeRollbackFailed
	if r.rollbackPlan.Status >= 200 && r.rollbackPlan.Status < 300 {
		r.outcome = OutcomeRolledBack
	}
	return r, nil
}

func requestOf(method, endpoint, body string, rep reply) Request {
	q := Request{Method: method, Endpoint: endpoint, BodyBytes: len(body), Status: rep.status, Error: rep.err}
	if body != "" {
		sum := sha256.Sum256([]byte(body))
		q.BodySHA256 = hex.EncodeToString(sum[:])
	}
	return q
}

func stateOf(rep reply) State {
	return State{Captured: true, Reachable: rep.reachable, Status: rep.status, SHA256: rep.sha256, BytesHashed: rep.bytes, Error: rep.err}
}

// do sends ONE request on its own connection (TLS-wrapped for "https") and
// reads the status line, headers and the body. The body is either fingerprinted
// (hash=true) or discarded; it is never kept. The request is written by hand,
// framed by Content-Length, with Connection: close. Every value that reaches
// the request line or a header was validated (validPath, validHost,
// validContentType, allowed methods).
func (p *prober) do(ctx context.Context, method, path, ctype, body string, hash bool) (reply, error) {
	var res reply
	if p.budget <= 0 {
		return res, fmt.Errorf("%w: request budget exhausted", errFatal)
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
	conn, err := p.d.DialContext(dctx, "tcp", net.JoinHostPort(p.addr, strconv.Itoa(p.port)))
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
			// #nosec G402 -- the engine acts on the asset named by the signed
			// token, whatever the certificate's trust; the change is still
			// bounded by the approved request and reversible, and the evidence
			// never claims anything about the certificate.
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

	var b strings.Builder
	b.WriteString(method + " " + path + " HTTP/1.1\r\n")
	b.WriteString("Host: " + p.host + "\r\n")
	b.WriteString("User-Agent: " + userAgent + "\r\n")
	b.WriteString("Accept: */*\r\n")
	if method != http.MethodGet && method != http.MethodDelete {
		b.WriteString("Content-Type: " + ctype + "\r\n")
		b.WriteString("Content-Length: " + strconv.Itoa(len(body)) + "\r\n")
	}
	b.WriteString("Connection: close\r\n\r\n")
	if method != http.MethodGet && method != http.MethodDelete {
		b.WriteString(body)
	}
	if _, err := rw.Write([]byte(b.String())); err != nil {
		if fatal(ctx, err) {
			return res, fmt.Errorf("%w: %v", errFatal, err)
		}
		res.err = oneLine(err.Error())
		return res, nil
	}

	br := bufio.NewReaderSize(rw, 8<<10)
	httpResp, err := http.ReadResponse(br, &http.Request{Method: method})
	if err != nil {
		if fatal(ctx, err) {
			return res, fmt.Errorf("%w: %v", errFatal, err)
		}
		res.err = oneLine(err.Error())
		return res, nil
	}
	defer func() { _ = httpResp.Body.Close() }()
	res.reachable = true
	res.status = httpResp.StatusCode

	if hash {
		h := sha256.New()
		n, rerr := io.Copy(h, io.LimitReader(httpResp.Body, maxStateBytes))
		if rerr != nil && fatal(ctx, rerr) {
			return res, fmt.Errorf("%w: %v", errFatal, rerr)
		}
		res.bytes = int(n)
		res.sha256 = hex.EncodeToString(h.Sum(nil))
		if rerr != nil {
			res.err = oneLine(rerr.Error())
		}
		return res, nil
	}
	if _, rerr := io.Copy(io.Discard, io.LimitReader(httpResp.Body, maxDiscardBytes)); rerr != nil && fatal(ctx, rerr) {
		return res, fmt.Errorf("%w: %v", errFatal, rerr)
	}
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

// oneLine bounds and sanitises a value that came from the network: control
// characters (including "\r" and "\n") become a space, the result is valid
// UTF-8, and it is cut to maxHeaderField bytes on a rune boundary.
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
