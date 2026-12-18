// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package webcheck

import (
	"encoding/json"
	"github.com/SamGhosted/SENTINEL/ghost/internal/webtech"
	"time"
)

// ReportFormat identifies the evidence format.
const ReportFormat = "ghost.webcheck.v1"

// The result types keep signals only: booleans, a status code, fixed labels
// and a few bounded, sanitized values (oneLine). No response body is ever
// copied into them (§13).

// PageResult is the review of one declared path: the security headers absent
// from a 2xx response and whether the page is a directory index.
type PageResult struct {
	Path        string `json:"path"`
	Reachable   bool   `json:"reachable"`
	Status      int    `json:"status,omitempty"`
	ContentType string `json:"content_type,omitempty"`
	// MissingHeaders is only filled for a 2xx response, in the fixed review
	// order (never null).
	MissingHeaders   []string `json:"missing_headers"`
	DirectoryListing bool     `json:"directory_listing"`
	// Tech: technologies identified from the response (fixed labels and
	// strictly formed versions only, E5).
	Tech  []webtech.Tech `json:"tech,omitempty"`
	Error string         `json:"error,omitempty"`
}

// RedirectResult is the open-redirect check of one declared parameter. The
// redirect is not followed: only the host of the Location header is kept.
type RedirectResult struct {
	Path               string `json:"path"`
	Param              string `json:"param"`
	Reachable          bool   `json:"reachable"`
	Status             int    `json:"status,omitempty"`
	LocationHost       string `json:"location_host,omitempty"`
	RedirectsToWitness bool   `json:"redirects_to_witness"`
	Error              string `json:"error,omitempty"`
}

// ReflectionResult is the output-encoding check of one declared parameter.
type ReflectionResult struct {
	Path        string `json:"path"`
	Param       string `json:"param"`
	Reachable   bool   `json:"reachable"`
	Status      int    `json:"status,omitempty"`
	ContentType string `json:"content_type,omitempty"`
	// Reflected: the witness came back at all. HTML: the response is HTML.
	// Unencoded: the witness came back without output encoding in HTML, the
	// hygiene defect.
	Reflected bool   `json:"reflected"`
	HTML      bool   `json:"html"`
	Unencoded bool   `json:"unencoded"`
	Error     string `json:"error,omitempty"`
}

// ErrorResult is the error-handling check of one declared parameter:
// Signatures are labels from a fixed vocabulary, never text from the page.
type ErrorResult struct {
	Path       string   `json:"path"`
	Param      string   `json:"param"`
	Reachable  bool     `json:"reachable"`
	Status     int      `json:"status,omitempty"`
	Signatures []string `json:"signatures"`
	Error      string   `json:"error,omitempty"`
}

// AddressResult is every check made on one address and port.
type AddressResult struct {
	Address     string             `json:"address"`
	Port        int                `json:"port"`
	Pages       []PageResult       `json:"pages"`
	Redirects   []RedirectResult   `json:"redirects"`
	Reflections []ReflectionResult `json:"reflections"`
	Errors      []ErrorResult      `json:"errors"`
	SQLTimes    []SQLTimeResult    `json:"sql_times"`
}

// SQLTimeResult is a time-based SQL-injection probe (E27, decision D57): a
// harmless proof that reads and changes nothing. Three requests to the same
// parameter — a plain value, a value that asks the database to pause a fixed
// time, and the plain value again — and the response times. A reliably
// slower delayed request confirms the injected expression ran.
type SQLTimeResult struct {
	Path  string `json:"path"`
	Param string `json:"param"`
	// BaselineMs is the slower of the two plain requests; DelayedMs the one
	// carrying the pause expression; DelaySeconds the pause asked for.
	BaselineMs   int64 `json:"baseline_ms"`
	DelayedMs    int64 `json:"delayed_ms"`
	DelaySeconds int   `json:"delay_seconds"`
	Reachable    bool  `json:"reachable"`
	// Confirmed is true when the delayed request was slower than the
	// baseline by about the pause asked for: a time-based SQL injection.
	Confirmed bool   `json:"confirmed"`
	Error     string `json:"error,omitempty"`
}

// Stats are the counts of the run.
type Stats struct {
	Addresses int `json:"addresses"`
	Attempts  int `json:"attempts"`
	Responded int `json:"responded"`
	// Defects counts the detected defects (one per missing header, directory
	// index, redirect to the witness, unencoded reflection and verbose error).
	Defects int `json:"defects"`
}

// Report is the evidence of one execution. The same service and the same
// request give the same bytes (§13): lists are produced in a fixed order and
// the clock is injected.
type Report struct {
	Format      string `json:"format"`
	Engine      string `json:"engine"`
	Version     string `json:"version"`
	Level       string `json:"level"`
	GeneratedAt string `json:"generated_at"`
	Target      string `json:"target"`
	Scheme      string `json:"scheme"`
	Host        string `json:"host"`
	Method      string `json:"method"`
	Witness     string `json:"witness_domain"`
	Ports       []int  `json:"ports"`
	RateLimit   int    `json:"rate_limit_per_second"`
	// Complete is always true: a run that could not finish produces no report
	// at all (fail closed, Engine.Execute returns an error instead).
	Complete  bool            `json:"complete"`
	Stats     Stats           `json:"stats"`
	Addresses []AddressResult `json:"addresses"`
	Limits    []string        `json:"limits"`
}

// Marshal encodes the report deterministically.
func (r Report) Marshal() ([]byte, error) { return json.MarshalIndent(r, "", "  ") }

func buildReport(now time.Time, target, scheme, host string, ports []int, rate int, witness string, addrs []AddressResult, st Stats) Report {
	if addrs == nil {
		addrs = []AddressResult{}
	}
	limits := []string{
		"read-only: idempotent GET requests only, no body sent, no credentials, no write, no data extraction; a redirect is never followed",
		"only signals are kept (booleans, labels, a status code); at most 64 KiB of a response body is examined and none of it is stored",
		"a defect is reported only when the response itself shows it; a missing header is reviewed on 2xx responses only, and Strict-Transport-Security only over https",
		"the output-encoding check sends an inert value (letters, digits and one double quote, no markup); it reports an encoding hygiene defect, nothing more",
		"the open-redirect check points the declared parameter at a witness domain that cannot resolve (.invalid)",
	}
	return Report{
		Format: ReportFormat, Engine: Name, Version: Version, Level: "L3",
		GeneratedAt: now.UTC().Format(time.RFC3339), Target: target, Scheme: scheme, Host: host,
		Method: "one TCP connection per address, port and declared check (TLS handshake first for \"https\"); " +
			"one idempotent GET request, status line, headers and a bounded part of the body read, connection then closed",
		Witness: witness, Ports: ports, RateLimit: rate, Complete: true, Stats: st, Addresses: addrs, Limits: limits,
	}
}
