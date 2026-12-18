// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

// Package passive is the first L1 engine of GHOST: passive analysis of public
// data about an asset the organisation declared (docs/ghost/ARCHITECTURE.md
// §4.1, §8).
//
// What "passive" means here, strictly:
//   - the engine never connects to anything. It analyses public data that is
//     handed to it in the request parameters (DNS records, HTTP response
//     headers already published, a public certificate such as one found in a
//     certificate-transparency log). It holds no egress controller and
//     imports no network package, so it has no way to reach the network;
//   - every request goes through the real path: orchestrator, decision point,
//     journal, execution token. The decision point refuses a target outside
//     the mandate, and the engine itself refuses anything but L1;
//   - collecting the data is not this engine's job. A collector that talks to
//     the target would be an L2 engine, with its own token and egress session.
//
// Results are structured and reproducible (§13): the same input and
// reference time give the same bytes. Each finding carries a confidence level
// (confirmed, probable, theoretical) and the evidence that supports it. The
// ledger only receives the SHA-256 digest of the report (the orchestrator
// does that), never its content.
package passive

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/SamGhosted/SENTINEL/ghost/internal/egress"
	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
	"github.com/SamGhosted/SENTINEL/ghost/internal/orchestrator"
	"github.com/SamGhosted/SENTINEL/ghost/internal/policy"
)

const (
	// Name is the engine name used in action requests and in the technique
	// catalog of the decision point.
	Name    = "passive"
	Version = "0.1.0"

	// Techniques.
	TechDNS     = "dns-records"
	TechHeaders = "http-headers"
	TechCert    = "certificate"

	// Request parameters.
	ParamSubject = "subject" // hostname the data is about; must be a request target
	ParamSource  = "source"  // free label saying where the data comes from
	ParamRecords = "records" // dns-records input
	ParamHeaders = "headers" // http-headers input
	ParamCertPEM = "certificate_pem"

	// maxInput bounds each input: the engine parses untrusted text.
	maxInput = 64 << 10
	maxLines = 2000

	// The reference time of the analysis is the request's CreatedAt, which
	// the caller sets. It must lie at most maxRequestAge before the token
	// issuance and no later than clockSkew after it: a back-dated request
	// would otherwise make an expired certificate look valid.
	maxRequestAge = 24 * time.Hour
	clockSkew     = 5 * time.Minute
)

// technique ties a technique to its input parameter and analyser.
type technique struct {
	name    string
	input   string
	impact  string
	analyse func(subject string, data []byte, ref time.Time) (findings []Finding, obs map[string]string, err error)
}

var techniques = []technique{
	{TechDNS, ParamRecords, "none: offline analysis of public DNS records", analyseDNS},
	{TechHeaders, ParamHeaders, "none: offline analysis of published HTTP headers", analyseHeaders},
	{TechCert, ParamCertPEM, "none: offline analysis of a public certificate", analyseCert},
}

func lookup(name string) (technique, bool) {
	for _, t := range techniques {
		if t.name == name {
			return t, true
		}
	}
	return technique{}, false
}

// Engine is the passive L1 engine. It is stateless and safe for concurrent
// use.
type Engine struct {
	now func() time.Time
}

// New returns the engine, stamping planned requests with the system clock.
func New() *Engine { return &Engine{now: func() time.Time { return time.Now().UTC() }} }

// NewWithClock is New with an injected clock (tests).
func NewWithClock(now func() time.Time) *Engine { return &Engine{now: now} }

// Factory is an app.EngineFactory. The egress controller is deliberately
// ignored: this engine never opens a session.
func Factory(*egress.Controller) orchestrator.Engine { return New() }

// TechniqueRegistry is the part of the decision point's technique catalog
// the engine needs to declare itself (policy.MemStore satisfies it).
type TechniqueRegistry interface {
	PutTechnique(engine, technique string, info policy.TechniqueInfo)
}

// Register declares the techniques of the engine in the catalog the decision
// point checks (§8: the declaration is verified by policy, not trusted).
// DefaultPorts is required for a tcp token to be issued at all; the engine
// does not use it, since it never connects. It is FragileSafe because it
// makes no contact with the asset.
func Register(r TechniqueRegistry) {
	for _, t := range techniques {
		r.PutTechnique(Name, t.name, policy.TechniqueInfo{MinLevel: model.L1, FragileSafe: true, DefaultPorts: []int{443}})
	}
}

// Describe lists the techniques; all are L1.
func (*Engine) Describe() orchestrator.Description {
	d := orchestrator.Description{Name: Name, Version: Version}
	for _, t := range techniques {
		d.Techniques = append(d.Techniques, orchestrator.Technique{Name: t.name, MinLevel: model.L1, Impact: t.impact})
	}
	return d
}

// Plan builds one L1 request per technique whose input is present in
// obj.Params. The subject must be one of obj.Targets and is the only target
// of the requests. Nothing is executed.
func (e *Engine) Plan(_ context.Context, obj orchestrator.Objective) ([]model.ActionRequest, error) {
	subject, err := normSubject(obj.Params[ParamSubject])
	if err != nil {
		return nil, err
	}
	if !targetsInclude(obj.Targets, subject) {
		return nil, fmt.Errorf("passive: subject %q is not among the objective targets", truncate(subject))
	}
	var reqs []model.ActionRequest
	for _, t := range techniques {
		data, ok := obj.Params[t.input]
		if !ok {
			continue
		}
		if len(data) > maxInput {
			return nil, fmt.Errorf("passive: %s exceeds %d bytes", t.input, maxInput)
		}
		params := map[string]string{ParamSubject: subject, t.input: data}
		if s, ok := obj.Params[ParamSource]; ok {
			params[ParamSource] = s
		}
		now := e.now().UTC().Truncate(time.Second)
		sum := sha256.Sum256([]byte(strings.Join([]string{obj.MandateID, subject, t.name, data, now.Format(time.RFC3339)}, "\x00")))
		reqs = append(reqs, model.ActionRequest{
			ID: "passive-" + t.name + "-" + hex.EncodeToString(sum[:8]), MandateID: obj.MandateID,
			Engine: Name, Technique: t.name, RequestedBy: obj.RequestedBy,
			Targets: []string{subject}, Params: params, Level: model.L1,
			Justification: "passive analysis of public data", CreatedAt: now,
		})
	}
	if len(reqs) == 0 {
		return nil, errors.New("passive: the objective carries no input to analyse")
	}
	return reqs, nil
}

// Execute analyses the data of one authorized request. It does not use the
// token (there is no traffic to authorize) but still checks that it belongs
// to the request, and it refuses everything above L1 or outside its own
// catalog: a request the decision point let through by mistake still stops
// here (fail closed).
func (*Engine) Execute(ctx context.Context, tok model.ExecutionToken, req model.ActionRequest) (orchestrator.Result, error) {
	if err := ctx.Err(); err != nil {
		return orchestrator.Result{}, err
	}
	if req.Engine != Name {
		return orchestrator.Result{}, fmt.Errorf("passive: request is for engine %q", truncate(req.Engine))
	}
	if req.Level != model.L1 {
		return orchestrator.Result{}, fmt.Errorf("passive: %s is above L1; this engine only performs L1", req.Level)
	}
	// The token must be bound to this exact request, digest included: the
	// parameters analysed are those the decision point saw.
	digest, err := req.CheckedDigest()
	if err != nil || tok.RequestID != req.ID || tok.RequestDigest != digest {
		return orchestrator.Result{}, errors.New("passive: token does not belong to the request")
	}
	t, ok := lookup(req.Technique)
	if !ok {
		return orchestrator.Result{}, fmt.Errorf("passive: unknown technique %q", truncate(req.Technique))
	}
	subject, err := normSubject(req.Params[ParamSubject])
	if err != nil {
		return orchestrator.Result{}, err
	}
	if len(req.Targets) != 1 || !targetsInclude(req.Targets, subject) {
		return orchestrator.Result{}, errors.New("passive: the subject must be the single target of the request")
	}
	data, ok := req.Params[t.input]
	if !ok || len(data) == 0 || len(data) > maxInput {
		return orchestrator.Result{}, fmt.Errorf("passive: %s is missing or larger than %d bytes", t.input, maxInput)
	}
	if req.CreatedAt.IsZero() || tok.IssuedAt.IsZero() {
		return orchestrator.Result{}, errors.New("passive: request has no reference time")
	}
	ref := req.CreatedAt.UTC()
	if ref.Before(tok.IssuedAt.Add(-maxRequestAge)) || ref.After(tok.IssuedAt.Add(clockSkew)) {
		return orchestrator.Result{}, fmt.Errorf("passive: request time is not within %v before its token", maxRequestAge)
	}

	findings, obs, err := t.analyse(subject, []byte(data), ref)
	if err != nil {
		return orchestrator.Result{}, err
	}
	sortFindings(findings)
	in := sha256.Sum256([]byte(data))
	rep := Report{
		Engine: Name, Version: Version, Technique: t.name, Subject: subject,
		Source:      truncate(req.Params[ParamSource]),
		InputSHA256: hex.EncodeToString(in[:]), ReferenceTime: ref.Format(time.RFC3339),
		Observations: obs, Findings: findings,
	}
	body, err := rep.Marshal()
	if err != nil {
		return orchestrator.Result{}, err
	}
	return orchestrator.Result{Summary: rep.Summary(), Evidence: body}, nil
}

func sortFindings(f []Finding) {
	sort.Slice(f, func(i, j int) bool {
		if f[i].ID != f[j].ID {
			return f[i].ID < f[j].ID
		}
		return f[i].Evidence < f[j].Evidence
	})
}

func targetsInclude(targets []string, subject string) bool {
	for _, t := range targets {
		if n, err := policy.NormalizeTarget(t); err == nil && n == subject {
			return true
		}
	}
	return false
}

// normSubject accepts a hostname only: the data is about a named asset, and
// an address or range would widen what one analysis can claim.
func normSubject(s string) (string, error) {
	n, err := policy.NormalizeTarget(s)
	if err != nil || strings.Trim(n, "abcdefghijklmnopqrstuvwxyz0123456789.-_") != "" ||
		!strings.Contains(n, ".") || isDigitsAndDots(n) {
		return "", errors.New("passive: subject must be a hostname")
	}
	return strings.TrimSuffix(n, "."), nil
}

func isDigitsAndDots(s string) bool {
	for _, c := range s {
		if (c < '0' || c > '9') && c != '.' {
			return false
		}
	}
	return true
}

// truncate bounds free text copied into a report, cutting on a rune
// boundary so that the result stays valid UTF-8.
func truncate(s string) string {
	const max = 200
	if len(s) <= max {
		return s
	}
	cut := max
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + "…"
}
