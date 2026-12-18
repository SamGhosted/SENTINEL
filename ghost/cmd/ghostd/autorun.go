// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/attackpath"
	"github.com/SamGhosted/SENTINEL/ghost/internal/autorun"
	"github.com/SamGhosted/SENTINEL/ghost/internal/ctl"
	"github.com/SamGhosted/SENTINEL/ghost/internal/engines/active"
	"github.com/SamGhosted/SENTINEL/ghost/internal/engines/discovery"
	"github.com/SamGhosted/SENTINEL/ghost/internal/engines/fingerprint"
	"github.com/SamGhosted/SENTINEL/ghost/internal/engines/investigate"
	"github.com/SamGhosted/SENTINEL/ghost/internal/engines/webcheck"
	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
	"github.com/SamGhosted/SENTINEL/ghost/internal/orchestrator"
)

// maxDeclaredFile bounds -identities and -bindings: these are read whole into
// memory before Objective validation applies its own, tighter ceilings.
const maxDeclaredFile = 32<<20 + 1024

// cmdAutorun wires the autonomous assessment launcher (workstream R9,
// docs/ghost/TODO-FINALISATION.md §A) to a single objective, acting only
// through the running core ("ghostd serve"): every planned request is
// submitted over the client socket, so the decision point, the journal, the
// execution token and the egress controller apply exactly as for "ghostd
// submit". This command never approves on its own: an objective that needs a
// human approval halts, fail closed, and the operator approves the echoed
// request out of band ("ghostd approval approve") before running again. The
// Runner itself caps planning at L4 and requires the campaign frame (§12)
// from L3 up; nothing here raises either bound.
func cmdAutorun(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := newFlags("autorun", stderr)
	c := addCommon(fs)
	mandateID := fs.String("mandate", "", "mandate `id` covering every target (required)")
	as := fs.String("as", "", "requester (an operator of the mandate) (required)")
	targets := fs.String("targets", "", "comma-separated asset identifiers, exactly as the mandate covers them (required)")
	profile := fs.String("profile", "", "evaluation profile: rapide (L2, discovery only), standard (L3), approfondi (L3, higher rate), or personnalise (use the flags as given); fills -max-level and -rate when they are not set")
	maxLevel := fs.String("max-level", "", "highest level to plan, L1 to L4 (required unless -profile is given; never above the mandate's own level)")
	campaignID := fs.String("campaign", "", "campaign id announced to the decision point (§12; required from L3 up)")
	campaignTechniques := fs.String("campaign-techniques", "", "comma-separated technique ids the campaign frame covers")
	runID := fs.String("run-id", "", "run identifier (default: \"autorun\"; makes planned request ids unique)")
	prepare := fs.Bool("prepare", false, "plan the steps that need an approval (L3 and above), save their requests and stop: nothing is submitted")
	resume := fs.String("resume", "", "request `files` (comma-separated) saved by earlier runs that halted for approval, approved since with \"ghostd approval approve\"")
	title := fs.String("title", "", "report title")
	ports := fs.String("ports", "", "comma-separated TCP ports the engines look at")
	scheme := fs.String("scheme", "", "http or https (default http)")
	host := fs.String("host", "", "Host header / TLS server name override")
	rate := fs.Int("rate", 0, "connections per second asked of the engines (default 20)")
	activePaths := fs.String("active-paths", "", "comma-separated paths for the exposed-resource check (L3)")
	webPaths := fs.String("web-paths", "", "comma-separated paths for the web-conformity check (L3)")
	sqltimeParams := fs.String("sqltime-params", "", "\"/path:param,...\" parameters tested for a time-based SQL injection (L3, harmless)")
	redirectParams := fs.String("redirect-params", "", "\"/path:param,...\" open-redirect parameters to check (L3)")
	reflectParams := fs.String("reflect-params", "", "\"/path:param,...\" reflected-parameter checks (L3)")
	errorParams := fs.String("error-params", "", "\"/path:param,...\" error-triggering parameters to check (L3)")
	investigatePaths := fs.String("investigate-paths", "", "comma-separated paths for the characterization engine (L4)")
	signatures := fs.String("signatures", "", "\"name=pattern,...\" signatures for the characterization engine (L4)")
	identities := fs.String("identities", "", "optional client identity export `file` (idgraph format); composed offline with the findings")
	bindings := fs.String("bindings", "", "optional `file` (JSON array of {\"host\":...,\"principal\":...}); required together with -identities")
	format := fs.String("format", "markdown", "report `format`: markdown or json")
	out := fs.String("out", "", "write the report to this `file`; default standard output")
	if fs.Parse(args) != nil || fs.NArg() != 0 {
		return exitUsage
	}
	if *profile != "" {
		lvl, pr, ok := profilePreset(*profile)
		if !ok {
			fmt.Fprintf(stderr, "unknown profile %q (rapide, standard, approfondi, personnalise)\n", *profile)
			return exitUsage
		}
		if *maxLevel == "" {
			*maxLevel = lvl
		}
		if *rate == 0 && pr > 0 {
			*rate = pr
		}
	}
	if *mandateID == "" || *as == "" || *targets == "" || *maxLevel == "" {
		fmt.Fprintln(stderr, "autorun needs -mandate, -as, -targets and -max-level (or -profile)")
		return exitUsage
	}
	if *format != "markdown" && *format != "json" {
		fmt.Fprintf(stderr, "unknown format %q (markdown or json)\n", *format)
		return exitUsage
	}
	level, err := parseLevel(*maxLevel)
	if err != nil {
		return fail(stderr, err)
	}
	obj := autorun.Objective{
		MandateID: *mandateID, RequestedBy: *as, Targets: splitComma(*targets),
		MaxLevel: level, CampaignID: *campaignID, CampaignTechniques: splitComma(*campaignTechniques),
		RunID: *runID, Title: *title,
		Declaration: autorun.Declaration{
			Scheme: *scheme, Host: *host, RateRPS: *rate,
			ActivePaths: *activePaths, WebPaths: *webPaths,
			RedirectParams: *redirectParams, ReflectParams: *reflectParams, ErrorParams: *errorParams, SQLTimeParams: *sqltimeParams,
			InvestigatePaths: *investigatePaths, Signatures: *signatures,
		},
	}
	if *ports != "" {
		pl, err := parsePorts(*ports)
		if err != nil {
			return fail(stderr, err)
		}
		obj.Declaration.Ports = pl
	}
	if (*identities == "") != (*bindings == "") {
		fmt.Fprintln(stderr, "autorun: -identities and -bindings go together")
		return exitUsage
	}
	if *identities != "" {
		data, err := os.ReadFile(*identities) // #nosec G304 -- the operator's own file
		if err != nil {
			return fail(stderr, err)
		}
		if len(data) > maxDeclaredFile {
			return fail(stderr, fmt.Errorf("-identities: file too large"))
		}
		obj.Identities = data
		bdata, err := os.ReadFile(*bindings) // #nosec G304 -- the operator's own file
		if err != nil {
			return fail(stderr, err)
		}
		if len(bdata) > maxDeclaredFile {
			return fail(stderr, fmt.Errorf("-bindings: file too large"))
		}
		var bs []attackpath.Binding
		if err := json.Unmarshal(bdata, &bs); err != nil {
			return fail(stderr, fmt.Errorf("-bindings: %w", err))
		}
		obj.Bindings = bs
	}

	// A request saved by an earlier halted run and approved since (lab
	// correction C24): replayed as is, so the approvals still match it.
	resumed := map[string]model.ActionRequest{}
	for _, file := range splitComma(*resume) {
		raw, err := os.ReadFile(file) // #nosec G304 -- the operator's own file
		if err != nil {
			return fail(stderr, err)
		}
		var saved struct {
			Request ctl.RequestJSON `json:"request"`
		}
		if err := json.Unmarshal(raw, &saved); err != nil || saved.Request.ID == "" || saved.Request.CreatedAt == nil {
			return fail(stderr, fmt.Errorf("-resume: not a saved request"))
		}
		req := saved.Request.Action(time.Now(), func() string { return "" })
		resumed[req.ID] = req
	}
	var awaiting string
	runner, err := autorun.New(autorun.Config{
		Guard: autorunGuard{socket: c.socket(), as: *as},
		Engines: map[string]autorun.Planner{
			discovery.Name:   discovery.New(discovery.Config{}),
			fingerprint.Name: fingerprint.New(fingerprint.Config{}),
			active.Name:      active.New(active.Config{}),
			webcheck.Name:    webcheck.New(webcheck.Config{}),
			investigate.Name: investigate.New(investigate.Config{}),
		},
		Clock:  realClock{},
		Resume: resumed,
		OnAwaiting: func(req model.ActionRequest) {
			awaiting = filepath.Join(*c.data, "autorun-attente-"+req.ID+".json")
			b, _ := json.MarshalIndent(map[string]any{"request": ctl.RequestOf(req)}, "", "  ")
			if err := os.WriteFile(awaiting, b, 0o600); err != nil {
				awaiting = ""
				fmt.Fprintf(stderr, "autorun: request awaiting approval not saved: %v\n", err)
			}
		},
		// Approve is deliberately left nil: this command never approves on its
		// own (§25 invariants). A step that needs a human approval halts, fail
		// closed; see the halt message for the next step.
	})
	if err != nil {
		return fail(stderr, err)
	}
	if *prepare {
		reqs, err := runner.Prepare(context.Background(), obj)
		if err != nil {
			return fail(stderr, err)
		}
		if len(reqs) == 0 {
			fmt.Fprintln(stdout, "autorun: no step needs an approval for this objective: run it without -prepare")
			return exitOK
		}
		var files []string
		for _, req := range reqs {
			f := filepath.Join(*c.data, "autorun-attente-"+req.ID+".json")
			b, _ := json.MarshalIndent(map[string]any{"request": ctl.RequestOf(req)}, "", "  ")
			if err := os.WriteFile(f, b, 0o600); err != nil {
				return fail(stderr, err)
			}
			files = append(files, f)
			fmt.Fprintf(stdout, "autorun: %s/%s (%s) awaiting approval: %s\n", req.Engine, req.Technique, req.Level, f)
		}
		fmt.Fprintf(stdout, "\n%d demande(s) en attente d'approbation. Dans la console : « Voir les demandes en attente », puis « Approuver les demandes en attente » (chaque approbateur, avec son compte), puis « Lancer les contrôles approuvés ».\n\n", len(files))
		fmt.Fprintln(stdout, "next steps (command line):")
		fmt.Fprintf(stdout, "  1. each approver, for each file: ghostd approval approve -data %s -in FILE -as <approver>\n", *c.data)
		fmt.Fprintf(stdout, "  2. run the same command without -prepare, with: -resume %s\n", strings.Join(files, ","))
		return exitOK
	}
	res, err := runner.Run(ctx, obj)
	if err != nil {
		return fail(stderr, err)
	}

	printAutorunSummary(stdout, res)
	if awaiting != "" {
		fmt.Fprintf(stdout, "autorun: request awaiting approval saved in %s\n", awaiting)
		fmt.Fprintf(stdout, "  1. each approver: ghostd approval approve -data %s -in %s -as <approver>\n", *c.data, awaiting)
		fmt.Fprintf(stdout, "  2. then run the same command again with: -resume %s\n", awaiting)
	}
	var b []byte
	if *format == "json" {
		if b, err = res.Report.Marshal(); err != nil {
			return fail(stderr, err)
		}
	} else {
		b = []byte(res.Report.RenderMarkdown())
	}
	if err := emit(*out, b, stdout); err != nil {
		return fail(stderr, err)
	}
	if res.Halted != nil {
		return exitError
	}
	return exitOK
}

// autorunGuard submits every planned request to the running core over the
// client socket, exactly like "ghostd submit": the decision point, the
// ledger, the execution token and the egress controller apply unchanged. It
// holds no other way to act.
type autorunGuard struct {
	socket, as string
}

func (g autorunGuard) Submit(ctx context.Context, req model.ActionRequest) (orchestrator.Outcome, error) {
	data, err := ctl.Call(ctx, g.socket, ctl.OpSubmit, g.as, ctl.RequestOf(req))
	if err != nil {
		return orchestrator.Outcome{}, err
	}
	var res ctl.SubmitResult
	if err := json.Unmarshal(data, &res); err != nil {
		return orchestrator.Outcome{}, err
	}
	out := orchestrator.Outcome{Decision: model.Decision{
		Reasons: res.Decision.Reasons, PolicyVersion: res.Decision.PolicyVersion, DecidedAt: res.Decision.DecidedAt,
	}}
	switch res.Status {
	case "executed":
		out.Status = orchestrator.StatusExecuted
		if res.Result != nil {
			out.Result = orchestrator.Result{Summary: res.Result.Summary, Evidence: []byte(res.Result.Evidence)}
		}
	case "denied":
		out.Status = orchestrator.StatusDenied
	case "awaiting_approval":
		out.Status = orchestrator.StatusAwaitingApproval
	default:
		return orchestrator.Outcome{}, fmt.Errorf("autorun: unknown submit status %q", res.Status)
	}
	return out, nil
}

// realClock is policy.Clock backed by the wall clock, for the Runner's
// report timestamp; nothing here needs a fixed clock.
type realClock struct{}

func (realClock) Now() time.Time { return time.Now() }

// profilePreset maps an evaluation profile to a default max level and rate
// (E30). "personnalise" sets nothing: the operator's own flags apply.
func profilePreset(name string) (level string, rate int, ok bool) {
	switch strings.ToLower(name) {
	case "rapide", "quick":
		return "L2", 10, true // discovery and fingerprint only, gentle
	case "standard":
		return "L3", 20, true
	case "approfondi", "deep":
		return "L3", 40, true
	case "personnalise", "personnalisé", "custom":
		return "", 0, true
	}
	return "", 0, false
}

// parseLevel accepts "L1".."L4" (case-insensitive) or a bare "1".."4".
func parseLevel(s string) (model.Level, error) {
	t := strings.ToUpper(strings.TrimSpace(s))
	t = strings.TrimPrefix(t, "L")
	n, err := strconv.Atoi(t)
	if err != nil {
		return 0, fmt.Errorf("-max-level %q: must be L1 to L4", s)
	}
	l := model.Level(n)
	if !l.Valid() || l > autorun.MaxLevel {
		return 0, fmt.Errorf("-max-level %q: must be L1 to %s", s, autorun.MaxLevel)
	}
	return l, nil
}

// splitComma splits a comma-separated list, dropping empty fields (so an
// empty flag yields nil, not [""]).
func splitComma(s string) []string {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	parts := strings.Split(s, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

// printAutorunSummary prints a short, operator-facing account of the run
// before the report itself (steps, findings, and the halt reason if any).
func printAutorunSummary(w io.Writer, res autorun.Result) {
	fmt.Fprintln(w, "autorun: steps")
	for _, s := range res.Steps {
		fmt.Fprintf(w, "  %-14s %-12s %-5s %-10s requests=%-3d findings=%-3d %s\n",
			s.Phase, s.Engine, s.Level, s.Status, s.Requests, s.Findings, s.Reason)
	}
	if res.Halted != nil {
		fmt.Fprintf(w, "autorun: HALTED (fail closed) at %s/%s: %s\n", res.Halted.Engine, res.Halted.Technique, res.Halted.Reason)
		fmt.Fprintln(w, "autorun: approve the halted request out of band (\"ghostd approval approve\") and run again, or narrow the objective")
	} else if !res.Complete {
		fmt.Fprintln(w, "autorun: PARTIAL: an engine did not cover everything asked; see the report's limits")
	} else {
		fmt.Fprintln(w, "autorun: complete")
	}
	fmt.Fprintf(w, "autorun: %d finding(s), %d catalogue technique(s) exercised\n", len(res.Findings), len(res.Exercised))
	if res.Composition.Performed {
		fmt.Fprintf(w, "autorun: composed %d escalation path(s), %d attack-path scenario(s) (offline hypotheses)\n", res.Composition.Paths, res.Composition.Scenarios)
	}
}
