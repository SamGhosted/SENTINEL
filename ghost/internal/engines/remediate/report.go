// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package remediate

import (
	"encoding/json"
	"time"
)

// ReportFormat identifies the evidence format.
const ReportFormat = "ghost.remediate.v1"

// Outcome values of a run.
const (
	// OutcomeApplied: the change was accepted (2xx) and, when a verify path was
	// declared, the state visibly changed. No rollback was needed.
	OutcomeApplied = "applied"
	// OutcomeRolledBack: the change failed or had no visible effect, and the
	// declared rollback was accepted (2xx).
	OutcomeRolledBack = "rolled-back"
	// OutcomeRollbackFailed: a rollback was needed and did not succeed. This
	// needs a human, immediately.
	OutcomeRollbackFailed = "rollback-failed"
)

// Request is one submitted request as the evidence records it. The raw body is
// never kept, only its length and SHA-256 (the body itself is in the approved
// request).
type Request struct {
	Method     string `json:"method"`
	Endpoint   string `json:"endpoint"`
	BodySHA256 string `json:"body_sha256,omitempty"`
	BodyBytes  int    `json:"body_bytes"`
	// Status is the HTTP status code; zero when no response was read.
	Status int    `json:"status,omitempty"`
	Error  string `json:"error,omitempty"`
}

// State is a fingerprint of the resource at the verify path. The response body
// is hashed while it is read and dropped.
type State struct {
	Captured  bool   `json:"captured"`
	Reachable bool   `json:"reachable"`
	Status    int    `json:"status,omitempty"`
	SHA256    string `json:"sha256,omitempty"`
	// BytesHashed is how many body bytes the fingerprint covers (at most
	// maxStateBytes).
	BytesHashed int    `json:"bytes_hashed,omitempty"`
	Error       string `json:"error,omitempty"`
}

// Rollback is the declared plan and what was done with it.
type Rollback struct {
	Plan Request `json:"plan"`
	// Attempted is true when the plan was executed; Reason says why.
	Attempted bool   `json:"attempted"`
	Reason    string `json:"reason,omitempty"`
}

// Report is the evidence of one execution. The same service and the same
// request give the same bytes (§13): the clock is injected and nothing
// time-dependent comes from the service.
type Report struct {
	Format      string `json:"format"`
	Engine      string `json:"engine"`
	Version     string `json:"version"`
	Level       string `json:"level"`
	GeneratedAt string `json:"generated_at"`
	Target      string `json:"target"`
	Scheme      string `json:"scheme"`
	Host        string `json:"host"`
	Address     string `json:"address"`
	Port        int    `json:"port"`
	Method      string `json:"method"`
	RateLimit   int    `json:"rate_limit_per_second"`
	VerifyPath  string `json:"verify_path,omitempty"`
	// Change is the submitted change; its Status is the change's own answer.
	Change Request `json:"change"`
	Before State   `json:"before"`
	After  State   `json:"after"`
	// StateChanged is true when the after state differs from the before state
	// (only meaningful with a verify path).
	StateChanged bool     `json:"state_changed"`
	Rollback     Rollback `json:"rollback"`
	Outcome      string   `json:"outcome"`
	// Complete is always true: a run that could not finish produces no report
	// at all (fail closed, Engine.Execute returns an error instead).
	Complete bool     `json:"complete"`
	Limits   []string `json:"limits"`
}

// Marshal encodes the report deterministically.
func (r Report) Marshal() ([]byte, error) { return json.MarshalIndent(r, "", "  ") }

func limits() []string {
	return []string{
		"response bodies are never stored: only status codes and SHA-256 fingerprints of the before/after state; the change and rollback bodies are operator inputs held by the approved request, the evidence keeps their fingerprint only",
		"the fingerprint covers at most 1 MiB of the verify path's body; a state change beyond that is not visible to the verification",
		"verification only compares the verify path before and after: a change with no declared verify path is judged on its HTTP status alone",
		"a verified state that did not change triggers the declared rollback even if the change was an idempotent no-op: the engine prefers to restore the declared state over leaving it uncertain",
		"no redirect is followed and no authentication is attempted; at most one rollback request is made, with no retry",
	}
}

func buildReport(now time.Time, target, scheme, host, addr string, port, rate int, verifyPath string,
	change, rollbackPlan Request, before, after State, changed bool, attempted bool, reason, outcome string) Report {
	return Report{
		Format: ReportFormat, Engine: Name, Version: Version, Level: "L5",
		GeneratedAt: now.UTC().Format(time.RFC3339), Target: target, Scheme: scheme, Host: host, Address: addr, Port: port,
		Method: "one TCP connection per request (TLS handshake first for \"https\"), each request framed with Content-Length and Connection: close: " +
			"optional GET of the verify path, the declared change, optional GET of the verify path, and the declared rollback only if needed",
		RateLimit: rate, VerifyPath: verifyPath, Change: change, Before: before, After: after, StateChanged: changed,
		Rollback: Rollback{Plan: rollbackPlan, Attempted: attempted, Reason: reason},
		Outcome:  outcome, Complete: true, Limits: limits(),
	}
}
