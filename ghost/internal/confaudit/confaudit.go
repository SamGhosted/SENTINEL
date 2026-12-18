// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

// Package confaudit is GHOST's configuration audit (docs/ghost/AUDIT-CONFIGURATION.md):
// the part of a professional audit that checks how systems are configured
// against recognised baselines (CIS Benchmarks, ANSSI guides), the way an
// audit firm does it.
//
// The client runs a READ-ONLY collector GHOST provides (shell for Linux,
// PowerShell for Active Directory and Windows, the AWS and Azure command
// lines for the cloud) under an account of their choice; the collector
// writes one JSON export (ghost.confcollect.v1). GHOST analyses the export
// offline: it never holds the client's credentials and never acts on the
// system. Every check names its reference, says pass, fail, not applicable
// or unknown (data missing: never assumed), shows the observed value as
// evidence and gives the remediation.
package confaudit

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
	"unicode"

	"github.com/SamGhosted/SENTINEL/ghost/internal/finding"
)

// CollectFormat identifies a collector export.
const CollectFormat = "ghost.confcollect.v1"

// ReportFormat identifies an audit result.
const ReportFormat = "ghost.confaudit.v1"

// Engine and technique names used in findings.
const (
	Engine    = "confaudit"
	Technique = "configuration-review"
)

// MaxExport bounds an export file.
const MaxExport = 64 << 20

// Export is what a collector writes.
type Export struct {
	Format      string         `json:"format"`
	Platform    string         `json:"platform"` // linux, ad, windows, aws, azure
	Host        string         `json:"host"`     // host, domain, account or subscription audited
	Identity    *Identity      `json:"identity,omitempty"`
	CollectedAt string         `json:"collected_at"`
	Collector   string         `json:"collector"`
	Data        map[string]any `json:"data"`
}

// Identity tells two machines of the same name apart (lab correction C15):
// a hash of the machine's own identifier, and its addresses.
type Identity struct {
	MachineID string   `json:"machine_id,omitempty"`
	Addresses []string `json:"addresses,omitempty"`
}

// Key is a short stable identifier of the machine, empty if unknown.
func (i *Identity) Key() string {
	if i == nil || len(i.MachineID) < 8 {
		return ""
	}
	for _, r := range i.MachineID {
		if !strings.ContainsRune("0123456789abcdef", r) {
			return ""
		}
	}
	return i.MachineID[:8]
}

// Status of one check.
type Status string

const (
	Pass          Status = "pass"
	Fail          Status = "fail"
	NotApplicable Status = "not_applicable"
	Unknown       Status = "unknown" // the export lacks the data: reported, never guessed
)

// Level is the auditor's severity, one step finer than findings: critical
// maps to a high finding.
type Level string

const (
	Critical Level = "critical"
	High     Level = "high"
	Medium   Level = "medium"
	Low      Level = "low"
)

func (l Level) finding() finding.Severity {
	switch l {
	case Critical, High:
		return finding.High
	case Medium:
		return finding.Medium
	}
	return finding.Low
}

// Check is one control.
type Check struct {
	ID          string   // e.g. LNX-SSH-ROOT
	Platform    string   // linux, ad, windows, aws, azure
	Domain      string   // identity, network, logging, hardening, data, patching
	Title       string   // short, English (technical annex)
	TitleFR     string   // plain French (management summary)
	Level       Level    // severity when it fails
	Refs        []string // CIS / ANSSI / NIST references
	Risk        string   // what an attacker gains (French)
	Remediation string   // what to do (French)
	Eval        func(d Data) (Status, string)
}

// Data gives the checks typed access to an export's data.
type Data map[string]any

// Get returns the value at a dotted path, or nil. A key may itself hold
// dots (kernel parameters such as "kernel.randomize_va_space"): at each
// level the longest key that matches the rest of the path wins.
func (d Data) Get(path string) any {
	return get(map[string]any(d), strings.Split(path, "."))
}

func get(cur any, parts []string) any {
	if len(parts) == 0 {
		return cur
	}
	m, ok := cur.(map[string]any)
	if !ok {
		return nil
	}
	for n := len(parts); n >= 1; n-- {
		if v, ok := m[strings.Join(parts[:n], ".")]; ok {
			if r := get(v, parts[n:]); r != nil {
				return r
			}
		}
	}
	return nil
}

// Str returns a string value and whether it was present.
func (d Data) Str(path string) (string, bool) {
	v, ok := d.Get(path).(string)
	return strings.TrimSpace(v), ok
}

// Num returns a number and whether it was present (JSON numbers, or
// numeric strings as some collectors print them).
func (d Data) Num(path string) (float64, bool) {
	switch v := d.Get(path).(type) {
	case float64:
		return v, true
	case string:
		var f float64
		if _, err := fmt.Sscanf(strings.TrimSpace(v), "%g", &f); err == nil {
			return f, true
		}
	case bool:
		if v {
			return 1, true
		}
		return 0, true
	}
	return 0, false
}

// Bool returns a boolean and whether it was present.
func (d Data) Bool(path string) (bool, bool) {
	switch v := d.Get(path).(type) {
	case bool:
		return v, true
	case string:
		switch strings.ToLower(strings.TrimSpace(v)) {
		case "true", "yes", "1", "on", "enabled":
			return true, true
		case "false", "no", "0", "off", "disabled":
			return false, true
		}
	case float64:
		return v != 0, true
	}
	return false, false
}

// List returns a list value and whether it was present.
func (d Data) List(path string) ([]any, bool) {
	v, ok := d.Get(path).([]any)
	return v, ok
}

// Names returns the "name" (or string) of each element of a list, at most n.
func Names(l []any, n int) []string {
	var out []string
	for _, x := range l {
		if len(out) >= n {
			out = append(out, fmt.Sprintf("… (+%d)", len(l)-n))
			break
		}
		switch v := x.(type) {
		case string:
			out = append(out, v)
		case map[string]any:
			for _, k := range []string{"name", "Name", "SamAccountName", "id", "Id", "user"} {
				if s, ok := v[k].(string); ok {
					out = append(out, s)
					break
				}
			}
		}
	}
	return out
}

// Result is one check's outcome.
type Result struct {
	ID          string   `json:"id"`
	Domain      string   `json:"domain"`
	Title       string   `json:"title"`
	TitleFR     string   `json:"title_fr"`
	Level       Level    `json:"level"`
	Status      Status   `json:"status"`
	Observed    string   `json:"observed"`
	Refs        []string `json:"refs"`
	Risk        string   `json:"risk"`
	Remediation string   `json:"remediation"`
}

// Report is the audit of one export.
type Report struct {
	Format      string         `json:"format"`
	Platform    string         `json:"platform"`
	Host        string         `json:"host"`
	Identity    *Identity      `json:"identity,omitempty"`
	CollectedAt string         `json:"collected_at"`
	Collector   string         `json:"collector"`
	ExportSHA   string         `json:"export_sha256"`
	Results     []Result       `json:"results"`
	Counts      map[Status]int `json:"counts"`
	// Score is the share of applicable, known checks that pass, weighted by
	// level (critical 10, high 5, medium 2, low 1), 0 to 100.
	Score  int      `json:"score"`
	Limits []string `json:"limits"`
}

// Target names the audited asset in findings: platform, host and, when the
// collector gave them, its first address, so two machines of the same name
// stay apart (lab correction C15).
func (r Report) Target() string {
	t := r.Platform + ":" + r.Host
	if r.Identity != nil && len(r.Identity.Addresses) > 0 && r.Identity.Addresses[0] != "" {
		t += "@" + r.Identity.Addresses[0]
	}
	return t
}

// ParseExport decodes and checks an export.
func ParseExport(raw []byte) (Export, error) {
	if len(raw) == 0 || len(raw) > MaxExport {
		return Export{}, errors.New("confaudit: export empty or too large")
	}
	var e Export
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&e); err != nil {
		return Export{}, fmt.Errorf("confaudit: not a collector export: %w", err)
	}
	if e.Format != CollectFormat {
		return Export{}, fmt.Errorf("confaudit: format must be %s", CollectFormat)
	}
	if _, ok := catalogue[e.Platform]; !ok {
		return Export{}, fmt.Errorf("confaudit: unknown platform %q", e.Platform)
	}
	if e.Host == "" || len(e.Host) > 255 || e.Data == nil {
		return Export{}, errors.New("confaudit: the export names no host or holds no data")
	}
	e.Data = normalize(e.Data).(map[string]any)
	// The collection date, for checks that depend on it (end of support).
	e.Data["_meta"] = map[string]any{"collected_at": e.CollectedAt}
	return e, nil
}

// normalize turns json.Number into float64 everywhere.
func normalize(v any) any {
	switch x := v.(type) {
	case json.Number:
		f, _ := x.Float64()
		return f
	case map[string]any:
		for k, e := range x {
			x[k] = normalize(e)
		}
		return x
	case []any:
		for i, e := range x {
			x[i] = normalize(e)
		}
		return x
	}
	return v
}

var catalogue = map[string][]Check{}

func register(cs ...Check) {
	for _, c := range cs {
		catalogue[c.Platform] = append(catalogue[c.Platform], c)
	}
}

// Checks returns the controls of a platform (or all, for "").
func Checks(platform string) []Check {
	var out []Check
	for p, cs := range catalogue {
		if platform == "" || p == platform {
			out = append(out, cs...)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

func weight(l Level) int {
	switch l {
	case Critical:
		return 10
	case High:
		return 5
	case Medium:
		return 2
	}
	return 1
}

// Audit runs every check of the export's platform.
func Audit(raw []byte) (Report, error) {
	e, err := ParseExport(raw)
	if err != nil {
		return Report{}, err
	}
	sum := sha256.Sum256(raw)
	r := Report{Format: ReportFormat, Platform: e.Platform, Host: e.Host, Identity: e.Identity, CollectedAt: e.CollectedAt,
		Collector: e.Collector, ExportSHA: hex.EncodeToString(sum[:]), Counts: map[Status]int{}}
	got, total := 0, 0
	for _, c := range Checks(e.Platform) {
		st, obs := c.Eval(Data(e.Data))
		if len(obs) > 400 {
			obs = obs[:400] + "…"
		}
		r.Results = append(r.Results, Result{ID: c.ID, Domain: c.Domain, Title: c.Title, TitleFR: c.TitleFR, Level: c.Level,
			Status: st, Observed: obs, Refs: c.Refs, Risk: c.Risk, Remediation: c.Remediation})
		r.Counts[st]++
		if st == Pass || st == Fail {
			total += weight(c.Level)
			if st == Pass {
				got += weight(c.Level)
			}
		}
	}
	if total > 0 {
		r.Score = got * 100 / total
	}
	r.Limits = []string{
		"the audit reads what the collector exported, at its date: a setting changed since is not seen",
		"a check without the data it needs is reported unknown, never as passed",
		"configuration review complements, and does not replace, the intrusion tests and the organisational review",
	}
	if r.Counts[Unknown] > 0 {
		r.Limits = append(r.Limits, fmt.Sprintf("%d check(s) could not be assessed: run the collector with enough rights", r.Counts[Unknown]))
	}
	return r, nil
}

// failTitle states what was found, in French, with the observed value (lab
// correction C7: the English expected state, "SSH root login disabled",
// read as if everything were fine). The value comes from the export: it is
// reduced to plain text and clipped before it reaches a title.
func failTitle(x Result) string {
	t := x.TitleFR
	if t == "" {
		t = x.Title
	}
	t = "Écart : " + strings.TrimRight(t, ". ")
	if v := plainValue(x.Observed); v != "" {
		t += " — relevé : " + v
	}
	return t
}

// plainValue keeps a short, plain-text form of an observed value.
func plainValue(v string) string {
	var b strings.Builder
	space := false
	for _, r := range v {
		switch {
		case unicode.IsSpace(r):
			space = b.Len() > 0
			continue
		case !unicode.IsPrint(r), strings.ContainsRune("<>[]{}|`\\$", r):
			continue
		}
		if space {
			b.WriteByte(' ')
			space = false
		}
		b.WriteRune(r)
		if b.Len() >= 80 {
			return strings.TrimSpace(b.String()) + "…"
		}
	}
	return b.String()
}

// severityOf is the finding severity of a failed check. One case is graded
// down: root may log in by SSH with a key only ("prohibit-password", the
// Debian and Ubuntu default), which is less than password login (lab C7).
func severityOf(x Result) finding.Severity {
	// "without-password" is the older spelling of the same setting, still
	// printed by the OpenSSH of Ubuntu 20.04 (lab correction C26).
	if x.ID == "LNX-SSH-ROOT" && (strings.Contains(x.Observed, "prohibit-password") || strings.Contains(x.Observed, "without-password")) {
		return finding.Medium
	}
	return x.Level.finding()
}

// Findings turns the failed checks into common findings (one per check).
func Findings(r Report) ([]finding.Finding, error) {
	at := r.CollectedAt
	if _, err := time.Parse(time.RFC3339, at); err != nil {
		at = time.Now().UTC().Format(time.RFC3339)
	}
	var out []finding.Finding
	for i, x := range r.Results {
		if x.Status != Fail {
			continue
		}
		ex, _ := json.Marshal(x)
		f, err := finding.New(finding.Draft{
			Engine: Engine, Technique: Technique, Target: r.Target(), Rule: x.ID,
			Title: failTitle(x), Severity: severityOf(x), Confidence: finding.Confirmed,
			EvidenceOf: finding.Evidence{Ref: finding.Ref(r.ExportSHA, fmt.Sprintf("/results/%d", i)), SHA256: finding.Digest(string(ex))},
			ObservedAt: at,
		})
		if err != nil {
			return nil, err
		}
		out = append(out, f)
	}
	finding.Sort(out)
	return out, nil
}
