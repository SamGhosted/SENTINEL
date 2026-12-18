// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package investigate

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/egress"
	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
	"github.com/SamGhosted/SENTINEL/ghost/internal/orchestrator"
	"github.com/SamGhosted/SENTINEL/ghost/internal/policy"
)

const (
	// Name is the engine name, as declared to the orchestrator and the
	// technique catalog.
	Name    = "investigate"
	Version = "0.1.0"

	// TechniqueResourceCharacterization is the engine's only technique (L4,
	// §12). See doc.go for its exact scope and limits.
	TechniqueResourceCharacterization = "resource-characterization"

	// ParamPaths carries the operator-declared, comma-separated list of paths
	// to characterise (required). Each is part of the request's canonical
	// digest, like every parameter.
	ParamPaths = "paths"
	// ParamSignatures carries the operator-declared sensitive-content markers
	// (required): a ";"-separated list of "label=marker" pairs. The marker is
	// a fixed literal searched for case-insensitively in the bounded excerpt;
	// only the label of a marker that matched is ever recorded. Part of the
	// digest: an approver sees exactly what will be searched for.
	ParamSignatures = "signatures"
	// ParamScheme selects "http" or "https" (default "https").
	ParamScheme = "scheme"
	// ParamHost overrides the Host header / TLS server name (default: the
	// target as given to Plan).
	ParamHost = "host"
	// ParamRunID makes the identifiers of planned requests unique per run
	// (tests); optional.
	ParamRunID = "run_id"

	schemeHTTP  = "http"
	schemeHTTPS = "https"

	// DefaultRate is the connection rate (per second) planned requests ask for
	// unless the operator sets Params["rate_rps"]. A deep-investigation read
	// has no reason to hurry (§13, §4.3).
	DefaultRate = 2

	defaultConnectTimeout  = 3 * time.Second
	defaultResponseTimeout = 4 * time.Second
	defaultMaxConnections  = 64
	defaultMaxAddresses    = 8
	defaultMaxRate         = 5
	hardMaxRate            = 10

	// Hard ceilings, whatever the configuration.
	hardMaxConnections = 512
	hardMaxAddresses   = 32
	// hardMaxPaths bounds one request: this characterises specific,
	// operator-declared paths, never a generic scan.
	hardMaxPaths = 25
	// hardMaxSignatures bounds the markers of one request.
	hardMaxSignatures = 20
	maxPathBytes      = 200
	maxHostBytes      = 255
	// maxMarkerBytes bounds one declared marker; maxLabelBytes its label.
	maxMarkerBytes = 160
	maxLabelBytes  = 40

	// maxExcerptBytes bounds how much of a response body is ever read into
	// memory to match the declared markers. The bytes are discarded straight
	// after matching; nothing beyond match labels and a fingerprint is kept.
	maxExcerptBytes = 8 << 10 // 8 KiB

	deadlineMargin = 2 * time.Second
)

// Clock is the time source (injected for reproducible tests).
type Clock interface{ Now() time.Time }

type sysClock struct{}

func (sysClock) Now() time.Time { return time.Now().UTC() }

// Signature is one operator-declared sensitive-content marker. Marker is the
// literal searched for; Label is what the evidence records when it matches.
type Signature struct {
	Label  string
	Marker string
}

// Config configures the engine.
type Config struct {
	// Egress opens the egress session every connection goes through
	// (required to execute; Factory sets it).
	Egress          egress.Opener
	Clock           Clock
	ConnectTimeout  time.Duration
	ResponseTimeout time.Duration
	MaxConnections  int
	MaxAddresses    int
	MaxRate         int
}

// Engine implements orchestrator.Engine.
type Engine struct{ cfg Config }

var _ orchestrator.Engine = (*Engine)(nil)

// New builds the engine.
func New(cfg Config) *Engine {
	if cfg.Clock == nil {
		cfg.Clock = sysClock{}
	}
	if cfg.ConnectTimeout <= 0 {
		cfg.ConnectTimeout = defaultConnectTimeout
	}
	if cfg.ResponseTimeout <= 0 {
		cfg.ResponseTimeout = defaultResponseTimeout
	}
	cfg.MaxConnections = bounded(cfg.MaxConnections, defaultMaxConnections, hardMaxConnections)
	cfg.MaxAddresses = bounded(cfg.MaxAddresses, defaultMaxAddresses, hardMaxAddresses)
	cfg.MaxRate = bounded(cfg.MaxRate, defaultMaxRate, hardMaxRate)
	return &Engine{cfg: cfg}
}

func bounded(v, def, hard int) int {
	if v <= 0 {
		return def
	}
	return min(v, hard)
}

// Factory returns an app.EngineFactory-compatible constructor that binds the
// engine to the egress controller of the assembly.
func Factory(cfg Config) func(*egress.Controller) orchestrator.Engine {
	return func(c *egress.Controller) orchestrator.Engine {
		if c != nil { // a nil *Controller must not become a non-nil Opener
			cfg.Egress = c
		}
		return New(cfg)
	}
}

// Catalog is what the decision point must know about the engine's technique
// (§8). It is not safe for fragile assets (§12.2): reading a resource's
// content, however small the excerpt, is exactly the kind of interaction a
// fragile system may not tolerate.
func Catalog() map[string]policy.TechniqueInfo {
	return map[string]policy.TechniqueInfo{
		TechniqueResourceCharacterization: {MinLevel: model.L4, FragileSafe: false},
	}
}

// Register records Catalog in a technique store such as policy.MemStore.
func Register(s interface {
	PutTechnique(engine, technique string, info policy.TechniqueInfo)
}) {
	for t, info := range Catalog() {
		s.PutTechnique(Name, t, info)
	}
}

// Describe implements orchestrator.Engine.
func (e *Engine) Describe() orchestrator.Description {
	return orchestrator.Description{Name: Name, Version: Version, Techniques: []orchestrator.Technique{
		{Name: TechniqueResourceCharacterization, MinLevel: model.L4,
			Impact: "one minimal HTTP GET per declared path; up to 8 KiB of the body is read to test operator-declared content markers, then discarded; " +
				"evidence keeps only the matched marker labels, a fingerprint and the response's claimed metadata (never the raw content); not for fragile assets",
			Params: []orchestrator.Param{
				{Name: ParamPaths, Required: true, Example: "/backup.sql"},
				{Name: ParamSignatures, Required: true, Example: "aws-secret=AKIA"},
				{Name: ParamScheme, Example: "https"},
				{Name: ParamHost, Example: "www.example.org"},
			}},
	}}
}

// Plan implements orchestrator.Engine: one L4 request per target, so a refusal
// on one target never hides the others. Params["paths"] and
// Params["signatures"] are required and canonicalised before they become part
// of the request an approver reviews.
func (e *Engine) Plan(_ context.Context, obj orchestrator.Objective) ([]model.ActionRequest, error) {
	if len(obj.Targets) == 0 {
		return nil, errors.New("investigate: no target")
	}
	paths, err := parsePaths(obj.Params[ParamPaths])
	if err != nil {
		return nil, err
	}
	sigs, err := parseSignatures(obj.Params[ParamSignatures])
	if err != nil {
		return nil, err
	}
	scheme, err := normalizeScheme(obj.Params[ParamScheme])
	if err != nil {
		return nil, err
	}
	if h, ok := obj.Params[ParamHost]; ok && !validHost(h) {
		return nil, fmt.Errorf("investigate: invalid %s parameter", ParamHost)
	}
	now := e.cfg.Clock.Now()
	var out []model.ActionRequest
	for _, t := range obj.Targets {
		if strings.TrimSpace(t) == "" {
			return nil, errors.New("investigate: empty target")
		}
		sum := sha256.Sum256([]byte(strings.Join([]string{obj.MandateID, TechniqueResourceCharacterization, t, obj.Params[ParamRunID]}, "\x00")))
		params := map[string]string{}
		for k, v := range obj.Params {
			params[k] = v
		}
		params[ParamPaths] = strings.Join(paths, ",")
		params[ParamSignatures] = joinSignatures(sigs)
		params[ParamScheme] = scheme
		if _, ok := params["rate_rps"]; !ok {
			params["rate_rps"] = strconv.Itoa(DefaultRate)
		}
		out = append(out, model.ActionRequest{
			ID: "inv-" + hex.EncodeToString(sum[:6]), MandateID: obj.MandateID, Engine: Name, Technique: TechniqueResourceCharacterization,
			RequestedBy: obj.RequestedBy, Targets: []string{t}, Params: params, Level: model.L4,
			Justification: "deep investigation: characterise whether declared paths expose content matching declared sensitive markers", CreatedAt: now,
		})
	}
	return out, nil
}

// CheckRequest implements orchestrator.RequestChecker: the parameters
// Execute needs, checked before the decision with the same code (C10).
func (e *Engine) CheckRequest(req model.ActionRequest) error {
	_, _, _, _, err := requestParams(req)
	return err
}

// requestParams reads and validates the parameters Execute uses. It reads
// the request only.
func requestParams(req model.ActionRequest) (paths []string, sigs []Signature, scheme, host string, err error) {
	if len(req.Targets) != 1 {
		return nil, nil, "", "", errors.New("investigate: exactly one target per request")
	}
	if paths, err = parsePaths(req.Params[ParamPaths]); err != nil {
		return nil, nil, "", "", err
	}
	if len(paths) == 0 {
		return nil, nil, "", "", errors.New("investigate: no path to characterise")
	}
	if sigs, err = parseSignatures(req.Params[ParamSignatures]); err != nil {
		return nil, nil, "", "", err
	}
	if scheme, err = normalizeScheme(req.Params[ParamScheme]); err != nil {
		return nil, nil, "", "", err
	}
	host = req.Params[ParamHost]
	if host == "" {
		host = defaultHost(req.Targets[0])
	}
	if !validHost(host) {
		return nil, nil, "", "", fmt.Errorf("investigate: invalid %s (a target that is a range, not a single host or name, needs an explicit %s)", ParamHost, ParamHost)
	}
	return paths, sigs, scheme, host, nil
}

// Execute implements orchestrator.Engine. Its only outputs are the Result and
// connections made through the egress session opened with tok.
func (e *Engine) Execute(ctx context.Context, tok model.ExecutionToken, req model.ActionRequest) (orchestrator.Result, error) {
	if req.Engine != Name || req.Technique != TechniqueResourceCharacterization {
		return orchestrator.Result{}, fmt.Errorf("investigate: request for %q/%q", req.Engine, req.Technique)
	}
	if req.Level < model.L4 {
		return orchestrator.Result{}, fmt.Errorf("investigate: %s needs level L4, request is %s", TechniqueResourceCharacterization, req.Level)
	}
	if len(req.Targets) != 1 {
		return orchestrator.Result{}, errors.New("investigate: exactly one target per request")
	}
	// The token must be the one issued for this very request.
	digest, err := req.CheckedDigest()
	if err != nil || tok.RequestID != req.ID || tok.RequestDigest != digest {
		return orchestrator.Result{}, errors.New("investigate: token does not match the request")
	}
	if e.cfg.Egress == nil {
		return orchestrator.Result{}, errors.New("investigate: no egress controller: execution refused")
	}
	paths, sigs, scheme, host, err := requestParams(req)
	if err != nil {
		return orchestrator.Result{}, err
	}

	ports, err := portList(tok.Ports)
	if err != nil {
		return orchestrator.Result{}, err
	}
	tcp := false
	for _, p := range tok.Protocols {
		tcp = tcp || p == "tcp"
	}
	if !tcp {
		return orchestrator.Result{}, errors.New("investigate: token does not allow tcp")
	}
	addrs, err := expand(tok.Addresses, e.cfg.MaxAddresses)
	if err != nil {
		return orchestrator.Result{}, err
	}

	// The worst-case number of connections must fit the budget BEFORE
	// anything is opened (fail closed, not cut halfway through).
	n := len(addrs) * len(ports) * len(paths)
	if n > e.cfg.MaxConnections {
		return orchestrator.Result{}, fmt.Errorf("investigate: %d address(es) x %d port(s) x %d path(s) = %d connections exceed the budget of %d; narrow the request",
			len(addrs), len(ports), len(paths), n, e.cfg.MaxConnections)
	}
	rate := min(max(tok.MaxRate, 1), e.cfg.MaxRate)
	var deadline time.Time
	if !tok.ExpiresAt.IsZero() {
		deadline = tok.ExpiresAt.Add(-deadlineMargin)
		need := time.Duration(n) * paceInterval(rate)
		if left := deadline.Sub(e.cfg.Clock.Now()); need > left {
			return orchestrator.Result{}, fmt.Errorf("investigate: %d connections at %d per second need at least %v, the token leaves %v; narrow the request",
				n, rate, need.Round(time.Second), max(left, 0).Round(time.Second))
		}
	}

	sess, err := e.cfg.Egress.OpenDialer(ctx, tok)
	if err != nil {
		return orchestrator.Result{}, fmt.Errorf("investigate: egress: %w", err)
	}
	defer sess.Close()

	p := &prober{
		d: sess, connectTimeout: e.cfg.ConnectTimeout, responseTimeout: e.cfg.ResponseTimeout,
		budget: e.cfg.MaxConnections, pace: pacer(rate), now: e.cfg.Clock.Now, deadline: deadline,
		scheme: scheme, host: host, signatures: sigs,
	}
	results, stats, err := p.sweep(ctx, addrs, ports, paths)
	if err != nil {
		return orchestrator.Result{}, err
	}
	rep := buildReport(e.cfg.Clock.Now().UTC(), req.Targets[0], scheme, host, ports, rate, sigs, results, stats)
	data, err := rep.Marshal()
	if err != nil {
		return orchestrator.Result{}, err
	}
	sum := sha256.Sum256(data)
	return orchestrator.Result{
		// The level of the request (an engine of level L4 also runs
		// under a request of a higher level): C12.
		Summary: fmt.Sprintf("investigate %s resource-characterization: %d address(es), %d path(s) read, %d matched a declared marker, evidence sha256:%s", req.Level,
			stats.Addresses, stats.Attempts, stats.Matched, hex.EncodeToString(sum[:])),
		Evidence: data,
	}, nil
}

// parsePaths validates and canonicalises the comma-separated path list (same
// rules as the active engine: each entry starts with "/" and uses only an
// unreserved character set, so nothing outside that set reaches the request
// line). The result is de-duplicated and sorted.
func parsePaths(raw string) ([]string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, errors.New("investigate: " + ParamPaths + " is required")
	}
	seen := map[string]bool{}
	var out []string
	for _, f := range strings.Split(raw, ",") {
		p := strings.TrimSpace(f)
		if !validPath(p) {
			return nil, fmt.Errorf("investigate: invalid path %q (must start with \"/\", printable ASCII letters, digits, \"/._~-\" only, at most %d bytes)", clip(p), maxPathBytes)
		}
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	if len(out) > hardMaxPaths {
		return nil, fmt.Errorf("investigate: more than %d paths in one request; split it", hardMaxPaths)
	}
	sort.Strings(out)
	return out, nil
}

// parseSignatures parses the ";"-separated "label=marker" list, validates each
// pair, de-duplicates by label and sorts by label: the same declaration
// always yields the same canonical bytes, in the request and in the evidence.
// A duplicate label with a different marker is refused rather than silently
// resolved, so what the approver reads is unambiguous.
func parseSignatures(raw string) ([]Signature, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, errors.New("investigate: " + ParamSignatures + " is required")
	}
	byLabel := map[string]string{}
	for _, f := range strings.Split(raw, ";") {
		f = strings.TrimSpace(f)
		if f == "" {
			continue
		}
		label, marker, ok := strings.Cut(f, "=")
		label = strings.TrimSpace(label)
		if !ok || !validLabel(label) {
			return nil, fmt.Errorf("investigate: invalid signature %q (want \"label=marker\", label letters/digits/\"_-\" at most %d bytes)", clip(f), maxLabelBytes)
		}
		if !validMarker(marker) {
			return nil, fmt.Errorf("investigate: invalid marker for label %q (printable ASCII, 1 to %d bytes)", clip(label), maxMarkerBytes)
		}
		if prev, dup := byLabel[label]; dup && prev != marker {
			return nil, fmt.Errorf("investigate: label %q declared twice with different markers", clip(label))
		}
		byLabel[label] = marker
	}
	if len(byLabel) == 0 {
		return nil, errors.New("investigate: no usable signature")
	}
	if len(byLabel) > hardMaxSignatures {
		return nil, fmt.Errorf("investigate: more than %d signatures in one request; split it", hardMaxSignatures)
	}
	out := make([]Signature, 0, len(byLabel))
	for l, m := range byLabel {
		out = append(out, Signature{Label: l, Marker: m})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Label < out[j].Label })
	return out, nil
}

// joinSignatures is the inverse of parseSignatures on a canonical slice.
func joinSignatures(sigs []Signature) string {
	parts := make([]string, len(sigs))
	for i, s := range sigs {
		parts[i] = s.Label + "=" + s.Marker
	}
	return strings.Join(parts, ";")
}

// validLabel accepts a short identifier: letters, digits, "_" and "-".
func validLabel(s string) bool {
	if s == "" || len(s) > maxLabelBytes {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '_', c == '-':
		default:
			return false
		}
	}
	return true
}

// validMarker accepts any non-empty run of printable ASCII (0x20..0x7e) up to
// maxMarkerBytes: a marker may legitimately contain spaces and punctuation
// (for example "BEGIN RSA PRIVATE KEY"), but never a control byte.
func validMarker(s string) bool {
	if s == "" || len(s) > maxMarkerBytes {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] > 0x7e {
			return false
		}
	}
	return true
}

// validPath accepts "/", one or more segments separated by "/", each made of
// unreserved characters (RFC 3986) only. No "..".
func validPath(p string) bool {
	if p == "" || len(p) > maxPathBytes || p[0] != '/' {
		return false
	}
	for i := 0; i < len(p); i++ {
		c := p[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case c == '/' || c == '.' || c == '_' || c == '-' || c == '~':
		default:
			return false
		}
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == ".." {
			return false
		}
	}
	return true
}

// validHost accepts a DNS name or address, optionally with ":port", and IPv6
// literals in brackets. The allowed set alone rules out request-line or header
// injection.
func validHost(h string) bool {
	if h == "" || len(h) > maxHostBytes {
		return false
	}
	for i := 0; i < len(h); i++ {
		c := h[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case c == '.' || c == '-' || c == ':' || c == '[' || c == ']' || c == '_':
		default:
			return false
		}
	}
	return true
}

// defaultHost derives a Host header / SNI value from the target as given to
// Plan, when the operator did not set ParamHost. A single-host CIDR becomes
// its bare address; a domain name is used as is; a wider range is left
// untouched, which validHost then refuses (it contains "/"), asking for an
// explicit ParamHost.
func defaultHost(target string) string {
	if p, err := netip.ParsePrefix(target); err == nil {
		if (p.Addr().Is4() && p.Bits() == 32) || (p.Addr().Is6() && p.Bits() == 128) {
			return p.Addr().String()
		}
	}
	return target
}

func normalizeScheme(raw string) (string, error) {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" {
		s = schemeHTTPS
	}
	if s != schemeHTTP && s != schemeHTTPS {
		return "", fmt.Errorf("investigate: %s must be %q or %q", ParamScheme, schemeHTTP, schemeHTTPS)
	}
	return s, nil
}

func clip(s string) string {
	if len(s) > 40 {
		return s[:40] + "…"
	}
	return s
}

// expand turns the token's addresses (single addresses or prefixes) into a
// sorted, de-duplicated list, bounded by max. A prefix larger than max is
// refused. This mirrors the active engine's expand (same rules).
func expand(tokenAddrs []string, max int) ([]netip.Addr, error) {
	if max <= 0 {
		return nil, errors.New("investigate: no address allowed")
	}
	seen := map[netip.Addr]bool{}
	for _, a := range tokenAddrs {
		if p, err := netip.ParsePrefix(a); err == nil {
			p, err = normalizePrefix(p)
			if err != nil {
				return nil, err
			}
			host := p.Addr().BitLen() - p.Bits()
			if host > 20 || uint64(1)<<host > uint64(max)+2 {
				return nil, fmt.Errorf("investigate: range %s is larger than %d addresses; split the request", p, max)
			}
			short := (p.Addr().Is4() && p.Bits() < 31) || (p.Addr().Is6() && p.Bits() < 127)
			for ip := p.Addr(); ip.IsValid() && p.Contains(ip); ip = ip.Next() {
				if short && (ip == p.Addr() || (p.Addr().Is4() && !p.Contains(ip.Next()))) {
					continue
				}
				seen[ip] = true
				if len(seen) > max {
					return nil, fmt.Errorf("investigate: more than %d addresses; split the request", max)
				}
			}
			continue
		}
		ip, err := netip.ParseAddr(a)
		if err != nil || ip.Zone() != "" {
			return nil, fmt.Errorf("investigate: unparsable token address %q", a)
		}
		seen[ip.Unmap()] = true
	}
	if len(seen) == 0 {
		return nil, errors.New("investigate: the token holds no address")
	}
	if len(seen) > max {
		return nil, fmt.Errorf("investigate: more than %d addresses; split the request", max)
	}
	out := make([]netip.Addr, 0, len(seen))
	for ip := range seen {
		out = append(out, ip)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Less(out[j]) })
	return out, nil
}

func normalizePrefix(p netip.Prefix) (netip.Prefix, error) {
	p = p.Masked()
	if p.Addr().Zone() != "" {
		return netip.Prefix{}, fmt.Errorf("investigate: scoped range %s", p)
	}
	if !p.Addr().Is4In6() {
		return p, nil
	}
	if p.Bits() < 96 {
		return netip.Prefix{}, fmt.Errorf("investigate: range %s mixes IPv4-mapped and IPv6 addresses", p)
	}
	return netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96).Masked(), nil
}

// portList is the token's ports, sorted, de-duplicated and valid.
func portList(tokenPorts []int) ([]int, error) {
	if len(tokenPorts) == 0 {
		return nil, errors.New("investigate: the token allows no port")
	}
	out := make([]int, 0, len(tokenPorts))
	for _, p := range tokenPorts {
		if p < 1 || p > 65535 {
			return nil, fmt.Errorf("investigate: invalid port %d in the token", p)
		}
		out = append(out, p)
	}
	sort.Ints(out)
	return dedupSorted(out), nil
}

func dedupSorted(s []int) []int {
	out := s[:0]
	for i, v := range s {
		if i == 0 || s[i-1] != v {
			out = append(out, v)
		}
	}
	return out
}

// paceInterval is the spacing of connection attempts at rate.
func paceInterval(rate int) time.Duration {
	rate = min(max(rate, 1), hardMaxRate)
	return time.Second * 11 / time.Duration(rate*10)
}

// pacer spaces connection attempts evenly: no burst.
func pacer(rate int) func(context.Context) error {
	interval := paceInterval(rate)
	var (
		mu   sync.Mutex
		next time.Time
	)
	return func(ctx context.Context) error {
		mu.Lock()
		now := time.Now()
		at := next
		if at.Before(now) {
			at = now
		}
		next = at.Add(interval)
		mu.Unlock()
		if wait := time.Until(at); wait > 0 {
			t := time.NewTimer(wait)
			defer t.Stop()
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-t.C:
			}
		}
		return ctx.Err()
	}
}
