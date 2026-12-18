// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

// Package credcheck verifies, read-only, whether a secret already found
// exposed in a client's own code (internal/codeaudit) is still live, so its
// revocation can be prioritized. It is the licit inversion of an offensive
// "credential validator" (decision D61, idea from OSINT's read-only
// validators rewritten in Go): it confirms a key the client owns is alive, it
// never uses the key for anything else.
//
// Safety is structural:
//   - read-only: for each provider exactly one fixed identity endpoint is
//     allowed (GitHub GET /user, GitLab GET /user, Slack auth.test, Stripe GET
//     /v1/account); no other call is ever made;
//   - the secret is never logged, never returned, never placed in a Detail or
//     an error — only a masked hint (two characters then ***);
//   - fail closed: no HTTP client, a transport error or any non-decisive
//     status yields Unknown, never Alive;
//   - the HTTP client is injected, so this package opens no socket on its own:
//     the caller routes it through the controlled egress and journals the
//     check before it runs (that wiring is the caller's, under a mandate).
//
// This package holds no policy: it does not decide whether a check is allowed
// (declared, owned asset; level L2; mandate window). The caller does, before
// calling Check.
package credcheck

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
)

// Provider is a secret issuer with a known read-only identity endpoint.
type Provider string

const (
	GitHub Provider = "github"
	GitLab Provider = "gitlab"
	Slack  Provider = "slack"
	Stripe Provider = "stripe"
)

// Status is the outcome of a liveness check.
type Status string

const (
	// Alive: the provider accepted the secret on its identity endpoint.
	Alive Status = "alive"
	// Dead: the provider rejected the secret (401/403), so it is revoked or
	// invalid.
	Dead Status = "dead"
	// Unknown: no decisive answer (no client, transport error, unexpected
	// status). Fail closed: never treated as alive.
	Unknown Status = "unknown"
	// Unsupported: the provider has no simple read-only identity endpoint
	// this package checks (e.g. AWS needs request signing; a Google API key
	// or a bare JWT has no universal identity call).
	Unsupported Status = "unsupported"
)

// Result is the outcome. Detail is a short, secret-free explanation safe to
// journal and show; Hint is the masked secret (two characters then ***).
type Result struct {
	Provider Provider `json:"provider"`
	Status   Status   `json:"status"`
	Detail   string   `json:"detail"`
	Hint     string   `json:"hint"`
}

// Confirms reports whether the result proves the secret is live, i.e. a
// finding about it can move from probable to confirmed.
func (r Result) Confirms() bool { return r.Status == Alive }

// Doer sends one HTTP request. *http.Client satisfies it; the caller injects
// one bound to the controlled egress so this package opens no socket itself.
type Doer interface {
	Do(*http.Request) (*http.Response, error)
}

// Checker performs the read-only identity call through the injected client.
type Checker struct {
	HTTP Doer
}

// ProviderFromRule maps a codeaudit secret rule ID (e.g. "SECRET-GITHUB") to a
// provider. ok is false for a rule with no supported liveness endpoint.
func ProviderFromRule(ruleID string) (Provider, bool) {
	switch strings.ToUpper(strings.TrimSpace(ruleID)) {
	case "SECRET-GITHUB":
		return GitHub, true
	case "SECRET-GITLAB":
		return GitLab, true
	case "SECRET-SLACK":
		return Slack, true
	case "SECRET-STRIPE":
		return Stripe, true
	default:
		return "", false
	}
}

// endpoint is the single read-only identity call allowed for a provider.
type endpoint struct {
	method string
	url    string
	// auth sets the authentication header(s) for the request from the secret.
	auth func(*http.Request, string)
}

// endpoints is the hard allowlist: one fixed call per provider, nothing else.
var endpoints = map[Provider]endpoint{
	GitHub: {method: http.MethodGet, url: "https://api.github.com/user",
		auth: func(r *http.Request, s string) { r.Header.Set("Authorization", "Bearer "+s) }},
	GitLab: {method: http.MethodGet, url: "https://gitlab.com/api/v4/user",
		auth: func(r *http.Request, s string) { r.Header.Set("PRIVATE-TOKEN", s) }},
	Slack: {method: http.MethodGet, url: "https://slack.com/api/auth.test",
		auth: func(r *http.Request, s string) { r.Header.Set("Authorization", "Bearer "+s) }},
	Stripe: {method: http.MethodGet, url: "https://api.stripe.com/v1/account",
		auth: func(r *http.Request, s string) { r.Header.Set("Authorization", "Bearer "+s) }},
}

// Check verifies whether secret is still live for provider, read-only. The
// secret is never logged or returned; Result carries only a masked hint.
func (c *Checker) Check(ctx context.Context, provider Provider, secret string) Result {
	res := Result{Provider: provider, Status: Unknown, Hint: mask(secret)}
	ep, ok := endpoints[provider]
	if !ok {
		res.Status, res.Detail = Unsupported, "no read-only identity endpoint for this provider"
		return res
	}
	if strings.TrimSpace(secret) == "" {
		res.Detail = "empty secret"
		return res
	}
	if c == nil || c.HTTP == nil {
		res.Detail = "no HTTP client: check not run (fail closed)"
		return res
	}
	req, err := http.NewRequestWithContext(ctx, ep.method, ep.url, nil)
	if err != nil {
		res.Detail = "request could not be built"
		return res
	}
	ep.auth(req, secret)
	resp, err := c.HTTP.Do(req)
	if err != nil {
		// Never echo err: a transport error could quote the URL with the
		// secret if it were ever placed there; keep it generic.
		res.Detail = "no answer from the provider (fail closed)"
		return res
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4<<10))
		_ = resp.Body.Close()
	}()
	res.Status, res.Detail = interpret(provider, resp)
	return res
}

// interpret turns a response status into a liveness verdict. Slack always
// answers 200 and signals validity in the body, so a 200 alone is not
// decisive there; the caller may refine with the body if needed.
func interpret(provider Provider, resp *http.Response) (Status, string) {
	switch {
	case resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden:
		return Dead, fmt.Sprintf("provider rejected the secret (HTTP %d): revoke if not already", resp.StatusCode)
	case resp.StatusCode >= 200 && resp.StatusCode < 300:
		if provider == Slack {
			return Unknown, "Slack answered 200; validity is in the body (not inspected)"
		}
		return Alive, fmt.Sprintf("provider accepted the secret (HTTP %d): still live, prioritize revocation", resp.StatusCode)
	default:
		return Unknown, fmt.Sprintf("no decisive answer (HTTP %d)", resp.StatusCode)
	}
}

// mask hides a secret: at most the first two characters, then ***. It never
// reveals enough to reconstruct the secret.
func mask(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	if len(s) <= 2 {
		return "***"
	}
	return s[:2] + "***"
}
