// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package webactive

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

// dialer is the part of *egress.Session the probe uses. Every address:port
// pair comes from the token (never from the engine's own resolution), and
// every connection is opened through it.
type dialer interface {
	DialContext(ctx context.Context, network, address string) (net.Conn, error)
}

// errFatal marks errors that must stop the whole execution: the egress
// controller refused or ended the session, the budget is spent, or the
// context ended. Anything else (connection refused, timeout, no HTTP
// response) is an observation about the service, not a reason to stop.
var errFatal = errors.New("webactive: execution stopped")

func fatal(ctx context.Context, err error) bool {
	return ctx.Err() != nil || errors.Is(err, egress.ErrDenied) || errors.Is(err, egress.ErrSessionEnded) ||
		errors.Is(err, egress.ErrRateExceeded) || errors.Is(err, egress.ErrTokenReused) ||
		errors.Is(err, egress.ErrTokenInvalid) || errors.Is(err, net.ErrClosed)
}

// userAgent identifies the engine. It carries no mandate or campaign
// identifier (deconfliction relies on the campaign notification, §12.1).
const userAgent = "ghost-webactive-audit/0.1 (authorized security assessment engine)"

// maxHeaderField bounds a response header value copied into the evidence: it
// comes from the target, which the engine never trusts.
const maxHeaderField = 120

// maxResponseBytes caps the status line and headers read from one response: a
// hostile server that streams headers without end is otherwise bounded only by
// the connection deadline, a memory spike per connection. The body is never
// read, so this bounds the whole read. 64 KiB is far above any legitimate
// header block (a base64 NTLM Type-2 challenge is a few KiB).
const maxResponseBytes = 64 << 10

type prober struct {
	d                               dialer
	pace                            func(context.Context) error
	connectTimeout, responseTimeout time.Duration
	budget                          int
	now                             func() time.Time
	deadline                        time.Time
	scheme, host                    string
	// origin, when set, is sent as the request Origin header and makes
	// fetch capture the CORS response headers. Empty for techniques that do
	// not probe CORS, so their evidence is unchanged.
	origin string
	// xForwardedHost, when set, is sent as the request X-Forwarded-Host
	// header and makes fetch capture the response Location header. Empty for
	// techniques that do not probe host-header reflection.
	xForwardedHost string
	// ntlm, when true, sends a fixed credential-less NTLM Type-1 negotiate
	// token and makes fetch capture the WWW-Authenticate response header.
	ntlm bool
	// authName and authValue, when both set, add one request header carrying a
	// credential resolved outside the engine (authenticated technique, L5
	// preproduction). Both are validated free of CR/LF before use; the value
	// is never logged or placed in the evidence.
	authName, authValue string
}

// sweepNTLM sends, for each address and port, one GET carrying a Type-1
// negotiate token and decodes the NTLM Type-2 challenge the server returns.
// The first fatal error stops the run (fail closed).
func (p *prober) sweepNTLM(ctx context.Context, addrs []netip.Addr, ports []int, path string) ([]NTLMResult, Stats, error) {
	var st Stats
	st.Addresses = len(addrs)
	out := []NTLMResult{}
	for _, a := range addrs {
		addr := a.String()
		for _, port := range ports {
			res, err := p.fetch(ctx, addr, port, path)
			if err != nil {
				return nil, Stats{}, err
			}
			st.Attempts++
			if res.Reachable {
				st.Responded++
			}
			nr := NTLMResult{Address: addr, Port: port, Status: res.Status, Error: res.Error}
			if token := ntlmChallengeToken(res.WWWAuthenticate); token != "" {
				nr.NTLMOffered = true
				info := parseType2(token)
				if info.OK {
					nr.TargetName = info.TargetName
					nr.NetBIOSDomain = info.NetBIOSDomain
					nr.NetBIOSComputer = info.NetBIOSComputer
					nr.DNSDomain = info.DNSDomain
					nr.DNSComputer = info.DNSComputer
					nr.DNSForest = info.DNSForest
					nr.Disclosed = info.Disclosed()
				}
			}
			if nr.Disclosed {
				st.Exposed++
			}
			out = append(out, nr)
		}
	}
	return out, st, nil
}

// ntlmChallengeToken extracts the base64 Type-2 token from a WWW-Authenticate
// value such as "NTLM TlRMTVNT..." (case-insensitive scheme). It returns ""
// when the header offers no NTLM token (e.g. a bare "NTLM" or "Negotiate").
func ntlmChallengeToken(wwwAuth string) string {
	for _, part := range strings.Split(wwwAuth, ",") {
		f := strings.TrimSpace(part)
		if len(f) > 5 && strings.EqualFold(f[:5], "NTLM ") {
			return strings.TrimSpace(f[5:])
		}
	}
	return ""
}

// sweepInteraction sends, for each address and port, one GET whose path
// carries the witness URL in the declared query parameter. It records only
// that the request was made and the target's status line; whether the target
// then dialled the collector is confirmed out-of-band (internal/oob), never
// here. The first fatal error stops the run (fail closed).
func (p *prober) sweepInteraction(ctx context.Context, addrs []netip.Addr, ports []int, path, query string) ([]OOBResult, Stats, error) {
	var st Stats
	st.Addresses = len(addrs)
	out := []OOBResult{}
	target := path + "?" + query
	for _, a := range addrs {
		addr := a.String()
		for _, port := range ports {
			res, err := p.fetch(ctx, addr, port, target)
			if err != nil {
				return nil, Stats{}, err
			}
			st.Attempts++
			if res.Reachable {
				st.Responded++
			}
			out = append(out, OOBResult{Address: addr, Port: port, Status: res.Status, Reachable: res.Reachable, Error: res.Error})
		}
	}
	return out, st, nil
}

// sweepHostHeader sends, for each address and port, one GET carrying the
// witness X-Forwarded-Host and records whether it is reflected into the
// redirect Location. The first fatal error stops the run (fail closed).
func (p *prober) sweepHostHeader(ctx context.Context, addrs []netip.Addr, ports []int, path string) ([]HHResult, Stats, error) {
	var st Stats
	st.Addresses = len(addrs)
	out := []HHResult{}
	for _, a := range addrs {
		addr := a.String()
		for _, port := range ports {
			res, err := p.fetch(ctx, addr, port, path)
			if err != nil {
				return nil, Stats{}, err
			}
			st.Attempts++
			if res.Reachable {
				st.Responded++
			}
			hr := HHResult{Address: addr, Port: port, Status: res.Status, Location: res.Location, Error: res.Error}
			hr.Reflected = res.Location != "" && strings.Contains(res.Location, p.xForwardedHost)
			if hr.Reflected {
				st.Exposed++
			}
			out = append(out, hr)
		}
	}
	return out, st, nil
}

// sweepCORS sends, for each address and port, one GET carrying the witness
// Origin and records whether the endpoint reflected it in
// Access-Control-Allow-Origin. The first fatal error stops the run (fail
// closed); no partial evidence is produced.
func (p *prober) sweepCORS(ctx context.Context, addrs []netip.Addr, ports []int, path string) ([]CORSResult, Stats, error) {
	var st Stats
	st.Addresses = len(addrs)
	out := []CORSResult{}
	for _, a := range addrs {
		addr := a.String()
		for _, port := range ports {
			res, err := p.fetch(ctx, addr, port, path)
			if err != nil {
				return nil, Stats{}, err
			}
			st.Attempts++
			if res.Reachable {
				st.Responded++
			}
			cr := CORSResult{
				Address: addr, Port: port, Status: res.Status,
				ACAO: res.ACAO, ACAC: res.ACAC, Error: res.Error,
			}
			cr.Reflected = res.ACAO != "" && res.ACAO == p.origin
			cr.Wildcard = res.ACAO == "*"
			cr.Credentials = strings.EqualFold(res.ACAC, "true")
			if cr.Reflected || cr.Wildcard {
				st.Exposed++
			}
			out = append(out, cr)
		}
	}
	return out, st, nil
}

// sweepBOLA confirms, for each address and port, whether the witness object
// answers without authentication. The baseline (a sibling identifier that
// cannot exist) is fetched first: a 2xx object answer with the same headers
// as the baseline proves nothing (an application that answers every
// identifier the same way). The first fatal error stops the whole run and no
// partial evidence is produced (fail closed).
func (p *prober) sweepBOLA(ctx context.Context, addrs []netip.Addr, ports []int, objectPath, baselinePath string) ([]AddressObject, Stats, error) {
	var st Stats
	st.Addresses = len(addrs)
	out := []AddressObject{}
	for _, a := range addrs {
		addr := a.String()
		for _, port := range ports {
			baseline, err := p.fetch(ctx, addr, port, baselinePath)
			if err != nil {
				return nil, Stats{}, err
			}
			st.Attempts++
			object, err := p.fetch(ctx, addr, port, objectPath)
			if err != nil {
				return nil, Stats{}, err
			}
			st.Attempts++
			if object.Reachable {
				st.Responded++
			}
			ao := AddressObject{Address: addr, Port: port, Object: object, Baseline: baseline}
			is2xx := object.Status >= 200 && object.Status < 300
			ao.Inconclusive = is2xx && sameResponse(object, baseline)
			ao.Exposed = is2xx && !ao.Inconclusive
			if ao.Exposed {
				st.Exposed++
			}
			out = append(out, ao)
		}
	}
	return out, st, nil
}

// fetch confirms one path: one TCP connection (TLS-wrapped for "https"), one
// minimal GET request, and the status line and headers of the response. The
// response body is never read, no credential is ever sent, no redirect is
// followed. The connection closes as soon as the headers are parsed.
func (p *prober) fetch(ctx context.Context, addr string, port int, path string) (ObjectResult, error) {
	res := ObjectResult{}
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
			// #nosec G402 -- confirming whether the object answers is the
			// point, whatever the certificate's trust; nothing sensitive is
			// sent, and the finding claims nothing about the certificate.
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

	extra := ""
	if p.origin != "" {
		extra += "Origin: " + p.origin + "\r\n"
	}
	if p.xForwardedHost != "" {
		extra += "X-Forwarded-Host: " + p.xForwardedHost + "\r\n"
	}
	if p.ntlm {
		// A Type-1 negotiate token carries no credential. The engine never
		// sends a Type-3, so nothing is ever authenticated.
		extra += "Authorization: NTLM " + type1Token() + "\r\n"
	}
	if p.authName != "" && p.authValue != "" && safeHeader(p.authName) && safeHeader(p.authValue) {
		// A credential resolved outside the engine (authenticated technique).
		// CR/LF-guarded to prevent header injection; never logged.
		extra += p.authName + ": " + p.authValue + "\r\n"
	}
	reqLine := "GET " + path + " HTTP/1.1\r\n" +
		"Host: " + p.host + "\r\n" +
		"User-Agent: " + userAgent + "\r\n" +
		"Accept: */*\r\n" +
		extra +
		"Connection: close\r\n\r\n"
	if _, err := rw.Write([]byte(reqLine)); err != nil {
		if fatal(ctx, err) {
			return res, fmt.Errorf("%w: %v", errFatal, err)
		}
		res.Error = oneLine(err.Error())
		return res, nil
	}

	br := bufio.NewReaderSize(io.LimitReader(rw, maxResponseBytes), 8<<10)
	httpResp, err := http.ReadResponse(br, nil)
	if err != nil {
		if fatal(ctx, err) {
			return res, fmt.Errorf("%w: %v", errFatal, err)
		}
		res.Error = oneLine(err.Error())
		return res, nil
	}
	_ = httpResp.Body.Close() // body intentionally never read
	res.Reachable = true
	res.Status = httpResp.StatusCode
	res.ContentType = oneLine(httpResp.Header.Get("Content-Type"))
	res.ContentLength = oneLine(httpResp.Header.Get("Content-Length"))
	res.ETag = oneLine(httpResp.Header.Get("ETag"))
	if p.origin != "" {
		res.ACAO = oneLine(httpResp.Header.Get("Access-Control-Allow-Origin"))
		res.ACAC = oneLine(httpResp.Header.Get("Access-Control-Allow-Credentials"))
	}
	if p.xForwardedHost != "" {
		res.Location = oneLine(httpResp.Header.Get("Location"))
	}
	if p.ntlm {
		res.WWWAuthenticate = clipLine(httpResp.Header.Get("WWW-Authenticate"), maxAuthField)
	}
	return res, nil
}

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
// control characters (including "\r" and "\n") become a space, the result is
// valid UTF-8, and it is cut to maxHeaderField bytes on a rune boundary.
func oneLine(s string) string { return clipLine(s, maxHeaderField) }

// clipLine sanitizes a target-supplied header value (control characters become
// a space or are dropped, the result is valid UTF-8) and cuts it to max bytes
// on a rune boundary. maxAuthField is used for the WWW-Authenticate header,
// whose base64 Type-2 token is longer than an ordinary header value.
func clipLine(s string, max int) string {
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
	if len(s) <= max {
		return s
	}
	cut := max
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + "…"
}

// maxAuthField bounds the WWW-Authenticate value: large enough for a base64
// NTLM Type-2 challenge (maxNTLMMessage decoded), still bounded against a
// hostile server.
const maxAuthField = 8 << 10

// sameResponse reports whether a 2xx object answer looks like the baseline's
// own answer: same content type and the same length or ETag. Bodies are
// never read, so headers are the comparison.
func sameResponse(obj, baseline ObjectResult) bool {
	ok2xx := func(x ObjectResult) bool { return x.Status >= 200 && x.Status < 300 }
	if !ok2xx(obj) || !ok2xx(baseline) || obj.ContentType != baseline.ContentType {
		return false
	}
	if obj.ETag != "" && obj.ETag == baseline.ETag {
		return true
	}
	return obj.ContentLength != "" && obj.ContentLength == baseline.ContentLength
}
