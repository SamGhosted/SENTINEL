// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package respond

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/SamGhosted/SENTINEL/ghost/internal/pqtls"
	"github.com/go-ldap/ldap/v3"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/egress"
	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
)

// The "api" executor (palier D5) applies authorized responses through the
// client's enforcement API: a small HTTPS interface in front of a firewall,
// an identity service or an endpoint agent, speaking one neutral protocol
// (docs/ghost/BLUE-REPONSE-AVANCEE.md):
//
//	POST   <base>/orders          {"order","action","target","subject","duration_seconds","expires_at"}
//	                              -> 200/201 {"ref","expires_at"}
//	DELETE <base>/orders/<ref>    -> 200/202/204, or 404 (already gone)
//
// The enforcement point lifts every order at its expires_at by itself: a
// containment ends at its term even if GHOST is stopped or unreachable.
//
// Every connection goes through the egress controller with the request's
// execution token: only the addresses the decision point resolved for the
// target, on the token's port, while the token is valid, the mandate live
// and no kill switch engaged. The certificate is checked against the
// target's name. The bearer token comes from the environment, never from
// world.json, and never appears in an error or the ledger.

// ExecutorAPI is the executor name of the enforcement API.
const ExecutorAPI = "api"

// DefaultAPIPort is the enforcement API port when its URL gives none.
const DefaultAPIPort = 443

// TargetHost in an endpoint URL stands for the request's target (the host
// itself for host-isolate, the enforcement point otherwise).
const TargetHost = "target"

// Endpoint is the enforcement API of one response type.
type Endpoint struct {
	// URL is https://HOST[:PORT]/BASE, HOST being the enforcement point's
	// asset identifier, or "target".
	URL string `json:"url"`
	// CAFile is a PEM bundle of the client's certificate authorities, when
	// the API's certificate is not issued by a public one.
	CAFile string `json:"ca_file,omitempty"`
	// Protocol is what the enforcement point speaks: "" for GHOST's order
	// API, "graph" for Microsoft Graph (identity responses, B24).
	// "ldap" for Active Directory over LDAPS (URL ldaps://DC:636/BASE-DN,
	// account-disable only, BindDN the response account).
	Protocol string `json:"protocol,omitempty"`
	BindDN   string `json:"bind_dn,omitempty"`
	// Group is the privileged group of privilege-remove: its object ID
	// (graph) or DN (ldap).
	Group string `json:"group,omitempty"`
}

type endpoint struct {
	host      string // the enforcement point, or TargetHost
	port      int
	base      string // path, without trailing slash
	roots     *x509.CertPool
	token     string
	tokenFile string
	proto     string
	bindDN    string
	group     string
}

// parseEndpoint checks an endpoint URL for action a, whose enforcement
// point is enforce ("" for actions applied on the host).
func parseEndpoint(e Endpoint, enforce string) (endpoint, error) {
	u, err := url.Parse(e.URL)
	scheme := "https"
	if e.Protocol == ProtocolLDAP {
		scheme = "ldaps"
	}
	if err != nil || u.Scheme != scheme || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Opaque != "" {
		return endpoint{}, errors.New("the URL must be https://HOST[:PORT]/PATH, without credentials, query or fragment")
	}
	host := strings.ToLower(u.Hostname())
	if host != TargetHost && host != enforce {
		return endpoint{}, fmt.Errorf("the URL host must be the enforcement point (%q) or %q: GHOST only reaches the target of the request", enforce, TargetHost)
	}
	port := DefaultAPIPort
	if e.Protocol == ProtocolLDAP {
		port = 636
	}
	if p := u.Port(); p != "" {
		if port, err = strconv.Atoi(p); err != nil || port < 1 || port > 65535 {
			return endpoint{}, errors.New("invalid port")
		}
	}
	base := strings.TrimSuffix(u.EscapedPath(), "/")
	if len(base) > 256 || strings.Contains(base, "..") || strings.Contains(u.Path, "..") || strings.Contains(u.Path, "\\") {
		return endpoint{}, errors.New("invalid path")
	}
	switch e.Protocol {
	case "", ProtocolGraph, ProtocolDefender:
	case ProtocolLDAP:
		dn := strings.TrimPrefix(u.Path, "/")
		if _, err := ldap.ParseDN(dn); err != nil || dn == "" {
			return endpoint{}, errors.New("the ldaps URL path must be the base DN")
		}
		if _, err := ldap.ParseDN(e.BindDN); err != nil || e.BindDN == "" || len(e.BindDN) > 512 {
			return endpoint{}, errors.New("an ldap endpoint needs a valid bind_dn")
		}
		if e.Group != "" {
			if _, err := ldap.ParseDN(e.Group); err != nil || len(e.Group) > 512 {
				return endpoint{}, errors.New("an ldap group must be a DN")
			}
		}
		return endpoint{host: host, port: port, base: dn, proto: e.Protocol, bindDN: e.BindDN, group: e.Group}, nil
	default:
		return endpoint{}, fmt.Errorf("unknown protocol %q", e.Protocol)
	}
	if e.Group != "" && !graphIDRE.MatchString(e.Group) {
		return endpoint{}, errors.New("a graph group must be an object ID")
	}
	return endpoint{host: host, port: port, base: base, proto: e.Protocol, group: e.Group}, nil
}

// port returns the API port of action a (DefaultAPIPort without endpoint).
func (s Settings) port(a Action) int {
	if e, ok := s.endpoints[a]; ok {
		return e.port
	}
	return DefaultAPIPort
}

// Session is an egress session (egress.Session).
type Session interface {
	DialContext(ctx context.Context, network, address string) (net.Conn, error)
	Close()
}

// Opener opens the egress session of an execution token.
type Opener interface {
	Open(ctx context.Context, tok model.ExecutionToken) (Session, error)
}

type egressOpener struct{ c *egress.Controller }

func (o egressOpener) Open(ctx context.Context, tok model.ExecutionToken) (Session, error) {
	s, err := o.c.Open(ctx, tok)
	if err != nil {
		return nil, err
	}
	return s, nil
}

// EgressOpener adapts the egress controller.
func EgressOpener(c *egress.Controller) Opener { return egressOpener{c} }

// APIConfig configures the API executor.
type APIConfig struct {
	Settings Settings          // validated, with executor "api"
	Tokens   map[Action]string // bearer tokens, from the environment
	// TokenFiles name files holding a token kept fresh by a separate
	// renewer (Microsoft Graph tokens last about an hour); a file is read
	// at each call and takes the place of Tokens.
	TokenFiles map[Action]string
	Egress     Opener
	Clock      interface{ Now() time.Time }
	// Timeout of one call (default 30 s).
	Timeout time.Duration
	// roots replaces the CA files (tests).
	roots *x509.CertPool
}

// APIExecutor applies orders through the enforcement APIs.
type APIExecutor struct {
	mu      sync.Mutex
	held    map[string]*heldSession // request ID -> session kept for one order (Begin)
	eps     map[Action]endpoint
	open    Opener
	clock   interface{ Now() time.Time }
	timeout time.Duration
}

// Bounds of the API calls.
const (
	maxAPIBody       = 64 << 10
	maxAPICAFile     = 1 << 20
	defaultAPITimout = 30 * time.Second
)

// NewAPIExecutor checks that every response the playbook enables has an
// endpoint and a token, and reads the CA files.
func NewAPIExecutor(cfg APIConfig) (*APIExecutor, error) {
	if cfg.Settings.Executor != ExecutorAPI {
		return nil, errors.New("respond: the settings do not choose the api executor")
	}
	if cfg.Egress == nil || cfg.Clock == nil {
		return nil, errors.New("respond: the api executor needs the egress controller and a clock")
	}
	x := &APIExecutor{eps: map[Action]endpoint{}, open: cfg.Egress, clock: cfg.Clock, timeout: cfg.Timeout}
	if x.timeout == 0 {
		x.timeout = defaultAPITimout
	}
	for a, ep := range cfg.Settings.endpoints {
		tok := cfg.Tokens[a]
		if f := cfg.TokenFiles[a]; f != "" {
			ep.tokenFile = f
			var err error
			if tok, err = readToken(f); err != nil {
				return nil, fmt.Errorf("respond: token file of %s: %w", a, err)
			}
		}
		if tok == "" || strings.ContainsAny(tok, " \t\r\n") || len(tok) > 8192 {
			return nil, fmt.Errorf("respond: no valid API token for %s (environment variable %s)", a, TokenEnv(a))
		}
		ep.token = tok
		ep.roots = cfg.roots
		if f := cfg.Settings.Endpoints[a].CAFile; f != "" && ep.roots == nil {
			pool, err := readCAFile(f)
			if err != nil {
				return nil, fmt.Errorf("respond: CA file of %s: %w", a, err)
			}
			ep.roots = pool
		}
		x.eps[a] = ep
	}
	return x, nil
}

// TokenEnv is the environment variable holding the API token of action a.
func TokenEnv(a Action) string {
	return "GHOST_BLUE_ENFORCE_TOKEN_" + strings.ToUpper(strings.ReplaceAll(string(a), "-", "_"))
}

func readCAFile(path string) (*x509.CertPool, error) {
	f, err := os.Open(path) // #nosec G304 -- path chosen by the instance administrator
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	b, err := io.ReadAll(io.LimitReader(f, maxAPICAFile+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxAPICAFile {
		return nil, errors.New("larger than 1 MiB")
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(b) {
		return nil, errors.New("no certificate")
	}
	return pool, nil
}

// ErrAPI reports a refused or failed API call (never with the token or the
// answer's content).
var ErrAPI = errors.New("respond: enforcement API call failed")

type apiOrder struct {
	Order           string `json:"order"`
	Action          Action `json:"action"`
	Target          string `json:"target"`
	Subject         string `json:"subject"`
	DurationSeconds int    `json:"duration_seconds"`
	ExpiresAt       string `json:"expires_at"`
}

type apiReceipt struct {
	Ref       string `json:"ref"`
	ExpiresAt string `json:"expires_at"`
}

// Apply sends the order and returns the enforcement point's receipt.
func (x *APIExecutor) Apply(ctx context.Context, o Order) (Receipt, error) {
	if x.eps[o.Action].proto == ProtocolDefender {
		return x.mdeApply(ctx, o)
	}
	if x.eps[o.Action].proto == ProtocolLDAP {
		return x.adApply(ctx, o)
	}
	if x.eps[o.Action].proto == ProtocolGraph {
		return x.graphApply(ctx, o)
	}
	now := x.clock.Now().UTC()
	expires := now.Add(o.Duration)
	body, _ := json.Marshal(apiOrder{Order: o.RequestID, Action: o.Action, Target: o.Target, Subject: o.Subject,
		DurationSeconds: int(o.Duration / time.Second), ExpiresAt: expires.Format(time.RFC3339)})
	status, answer, err := x.call(ctx, o, http.MethodPost, "/orders", body)
	if err != nil {
		return Receipt{}, err
	}
	if status != http.StatusOK && status != http.StatusCreated {
		return Receipt{}, fmt.Errorf("%w: status %d", ErrAPI, status)
	}
	var rc apiReceipt
	if err := json.Unmarshal(answer, &rc); err != nil || !refRE.MatchString(rc.Ref) {
		return Receipt{}, fmt.Errorf("%w: the answer has no valid reference", ErrAPI)
	}
	// The term shown is the one the enforcement point announces when it
	// gives one: GHOST asked for expires, but what stays applied is what
	// the enforcement point does. A later term is kept as announced (the
	// response then stays in force, visible to the emergency stop and
	// releasable, until that term), bounded by the longest response; an
	// earlier one is kept too. A missing or unreadable term is GHOST's.
	out := Receipt{Ref: rc.Ref, ExpiresAt: expires}
	if t, err := time.Parse(time.RFC3339, rc.ExpiresAt); err == nil && t.After(now) {
		out.ExpiresAt = t.UTC()
		if lim := now.Add(MaxDuration); out.ExpiresAt.After(lim) {
			out.ExpiresAt = lim
		}
	}
	return out, nil
}

// Release lifts an order by its reference.
func (x *APIExecutor) Release(ctx context.Context, o Order) error {
	if x.eps[o.Action].proto == ProtocolDefender {
		return x.mdeRelease(ctx, o)
	}
	if x.eps[o.Action].proto == ProtocolLDAP {
		return x.adRelease(ctx, o)
	}
	if x.eps[o.Action].proto == ProtocolGraph {
		return x.graphRelease(ctx, o)
	}
	if !refRE.MatchString(o.Release) {
		return fmt.Errorf("%w: invalid reference", ErrAPI)
	}
	status, _, err := x.call(ctx, o, http.MethodDelete, "/orders/"+url.PathEscape(o.Release), nil)
	if err != nil {
		return err
	}
	switch status {
	case http.StatusOK, http.StatusAccepted, http.StatusNoContent, http.StatusNotFound:
		return nil
	}
	return fmt.Errorf("%w: status %d", ErrAPI, status)
}

// call makes one HTTPS call to the order's target, through the egress
// session of its token.
func (x *APIExecutor) call(ctx context.Context, o Order, method, path string, body []byte) (int, []byte, error) {
	ep, ok := x.eps[o.Action]
	if !ok {
		return 0, nil, fmt.Errorf("%w: no endpoint for %s", ErrAPI, o.Action)
	}
	if ep.host != TargetHost && ep.host != o.Target {
		return 0, nil, fmt.Errorf("%w: the endpoint is not the order's target", ErrAPI)
	}
	if ep.tokenFile != "" {
		tok, err := readToken(ep.tokenFile)
		if err != nil {
			return 0, nil, fmt.Errorf("%w: token file unreadable", ErrAPI)
		}
		ep.token = tok
	}
	sess, done, err := x.session(ctx, o)
	if err != nil {
		return 0, nil, err
	}
	defer done()
	addrs := o.Token.Addresses
	dial := func(ctx context.Context, _, _ string) (net.Conn, error) {
		// The host asked for is ignored: GHOST connects only to the
		// addresses the decision point resolved for the target.
		var last error = errors.New("no address in the token")
		for _, a := range addrs {
			ip, err := netip.ParseAddr(a)
			if err != nil {
				continue // a range: not a single endpoint
			}
			c, err := sess.DialContext(ctx, "tcp", net.JoinHostPort(ip.String(), strconv.Itoa(ep.port)))
			if err == nil {
				return c, nil
			}
			last = err
		}
		return nil, last
	}
	client := &http.Client{
		Timeout: x.timeout,
		Transport: &http.Transport{
			DialContext:            dial,
			TLSClientConfig:        pqtls.Prefer(&tls.Config{ServerName: o.Target, RootCAs: ep.roots, MinVersion: tls.VersionTLS12}),
			DisableKeepAlives:      true,
			MaxResponseHeaderBytes: 16 << 10,
			Proxy:                  nil,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	raw := "https://" + net.JoinHostPort(o.Target, strconv.Itoa(ep.port)) + ep.base + path
	req, err := http.NewRequestWithContext(ctx, method, raw, bytes.NewReader(body))
	if err != nil {
		return 0, nil, fmt.Errorf("%w: request", ErrAPI)
	}
	req.Header.Set("Authorization", "Bearer "+ep.token)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Idempotency-Key", o.RequestID)
	resp, err := client.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return 0, nil, fmt.Errorf("%w: interrupted: %w", ErrAPI, ctx.Err())
		}
		return 0, nil, fmt.Errorf("%w: connection: %s", ErrAPI, scrub(err.Error(), ep.token))
	}
	defer func() { _ = resp.Body.Close() }()
	answer, err := io.ReadAll(io.LimitReader(resp.Body, maxAPIBody+1))
	if err != nil || len(answer) > maxAPIBody {
		return resp.StatusCode, nil, fmt.Errorf("%w: answer unreadable or too large", ErrAPI)
	}
	return resp.StatusCode, answer, nil
}

// scrub removes the token from a message (defence in depth: the transport
// errors do not carry headers).
func scrub(msg, token string) string {
	if token != "" {
		msg = strings.ReplaceAll(msg, token, "[token]")
	}
	return truncate(msg)
}

// Verify reads an order back: GET <base>/orders/<ref> answers 200 while the
// order is in force, 404 when it is not. An enforcement point that does
// not offer the read-back (405, 501) cannot be verified (ErrCannotVerify).
func (x *APIExecutor) Verify(ctx context.Context, o Order, rc Receipt) (bool, error) {
	if x.eps[o.Action].proto == ProtocolDefender {
		return x.mdeVerify(ctx, o, rc)
	}
	if x.eps[o.Action].proto == ProtocolLDAP {
		return x.adVerify(ctx, o, rc)
	}
	if x.eps[o.Action].proto == ProtocolGraph {
		return x.graphVerify(ctx, o, rc)
	}
	if !refRE.MatchString(rc.Ref) {
		return false, fmt.Errorf("%w: invalid reference", ErrAPI)
	}
	status, _, err := x.call(ctx, o, http.MethodGet, "/orders/"+url.PathEscape(rc.Ref), nil)
	if err != nil {
		return false, err
	}
	switch status {
	case http.StatusOK:
		return true, nil
	case http.StatusNotFound:
		return false, nil
	case http.StatusMethodNotAllowed, http.StatusNotImplemented:
		return false, ErrCannotVerify
	}
	return false, fmt.Errorf("%w: status %d", ErrAPI, status)
}

// readToken reads a token file (bounded, trimmed).
func readToken(path string) (string, error) {
	f, err := os.Open(path) // #nosec G304 -- path set by the administrator
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()
	b, err := io.ReadAll(io.LimitReader(f, 8193))
	if err != nil || len(b) > 8192 {
		return "", errors.New("unreadable or too large")
	}
	t := strings.TrimSpace(string(b))
	if t == "" || strings.ContainsAny(t, " \t\r\n") {
		return "", errors.New("not a single token")
	}
	return t, nil
}

// TokenFileEnv is the environment variable naming the token file of a.
func TokenFileEnv(a Action) string { return TokenEnv(a) + "_FILE" }

// heldSession is an egress session shared by the calls of one order: its
// execution token is single-use, and an order makes several calls (apply,
// read back, undo when not confirmed).
type heldSession struct {
	s    Session
	used bool
}

// Begin keeps the egress session of order o open until the returned
// function is called (the engine calls it once the order is settled).
func (x *APIExecutor) Begin(o Order) func() {
	x.mu.Lock()
	if x.held == nil {
		x.held = map[string]*heldSession{}
	}
	h := &heldSession{}
	x.held[o.RequestID] = h
	x.mu.Unlock()
	return func() {
		x.mu.Lock()
		delete(x.held, o.RequestID)
		x.mu.Unlock()
		if h.s != nil {
			h.s.Close()
		}
	}
}

// session returns the egress session of o: the held one when the order is
// in progress (opened at its first call), otherwise a session of its own.
func (x *APIExecutor) session(ctx context.Context, o Order) (Session, func(), error) {
	x.mu.Lock()
	h := x.held[o.RequestID]
	x.mu.Unlock()
	if h != nil {
		x.mu.Lock()
		defer x.mu.Unlock()
		if h.s == nil {
			if h.used {
				return nil, nil, fmt.Errorf("%w: egress session lost", ErrAPI)
			}
			h.used = true
			s, err := x.open.Open(ctx, o.Token)
			if err != nil {
				return nil, nil, fmt.Errorf("%w: egress: %w", ErrAPI, err)
			}
			h.s = s
		}
		return h.s, func() {}, nil
	}
	s, err := x.open.Open(ctx, o.Token)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: egress: %w", ErrAPI, err)
	}
	return s, s.Close, nil
}
