// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package ctl

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/audit"
	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/cases"
	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/detect"
	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/improve"
	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/respond"
)

// Operations of the continuous improvement (palier D7).
const (
	OpBlueFeedback         = "blue.feedback"
	OpBlueTuning           = "blue.tuning"
	OpBlueExerciseSave     = "blue.exercise.save"
	OpBlueExerciseList     = "blue.exercise.list"
	OpBlueExerciseEvaluate = "blue.exercise.evaluate" // reads the ledger: exclusive lock
	OpBlueScenarioSave     = "blue.scenario.save"
	OpBlueScenarioList     = "blue.scenario.list"
	OpBlueRegress          = "blue.regress"
	OpBlueReport           = "blue.report" // reads the ledger: exclusive lock
)

// ImproveSubdir holds the improvement book inside the data directory.
const ImproveSubdir = "blue-improve"

// BlueImproveRequest carries the fields of the improvement operations.
type BlueImproveRequest struct {
	Alert    string            `json:"alert,omitempty"`
	Verdict  improve.Verdict   `json:"verdict,omitempty"`
	Comment  string            `json:"comment,omitempty"`
	Exercise *improve.Exercise `json:"exercise,omitempty"`
	ID       string            `json:"id,omitempty"`
	Title    string            `json:"title,omitempty"`
	Case     string            `json:"case,omitempty"`
	Artifact string            `json:"artifact,omitempty"`
	Expect   []string          `json:"expect,omitempty"`
	Forbid   []string          `json:"forbid,omitempty"`
	Org      string            `json:"org,omitempty"`
	From     time.Time         `json:"from,omitempty"`
	To       time.Time         `json:"to,omitempty"`
	Text     bool              `json:"text,omitempty"` // report: add the text rendering
}

// BlueReportResult is a report and, on request, its text.
type BlueReportResult struct {
	improve.Report
	Text   string `json:"text,omitempty"`
	Digest string `json:"digest"` // SHA-256 of the report (JSON, without text and digest), journaled
}

func (s *Server) openImprove() (*improve.Book, error) {
	return improve.Open(improve.Config{Dir: filepath.Join(s.cfg.DataDir, ImproveSubdir), Journal: s.blueJournal, Clock: s.clock})
}

// startRegression replays the regression scenarios on the ruleset in use
// at start-up: a tuning that loses a detection is reported at once.
func (s *Server) startRegression(ctx context.Context, b *improve.Book, det *detect.Engine, warn func(string)) error {
	if len(b.Scenarios()) == 0 {
		return nil
	}
	reg, err := b.Regress(ctx, det.Ruleset(), s.intelSet(), actor)
	if err != nil {
		return err
	}
	for _, r := range reg.Results {
		if !r.Pass {
			warn(fmt.Sprintf("detection regression: scenario %s fails with the rules in use (missing %v, unexpected %v%s)",
				r.Scenario, r.Missing, r.Unexpected, map[bool]string{true: ", " + r.Error, false: ""}[r.Error != ""]))
		}
	}
	return nil
}

func (s *Server) blueImprove(ctx context.Context, op, who string, r BlueImproveRequest) (any, error) {
	mon, err := s.requireBlue(ctx, who)
	if err != nil {
		return nil, err
	}
	if who == "" {
		return nil, errors.New(op + " needs the identity of who acts (-as)")
	}
	b := s.improve
	if b == nil {
		return nil, errors.New("blue improvement is not available")
	}
	switch op {
	case OpBlueFeedback:
		a, ok := mon.Alerts.Get(r.Alert)
		if !ok {
			return nil, errors.New("blue.feedback: unknown alert (only the most recent alerts are kept)")
		}
		if err := s.mayRead(ctx, who, a.Org); err != nil {
			return nil, err
		}
		return b.Record(ctx, a, r.Verdict, r.Comment, who)
	case OpBlueTuning:
		orgs := s.readableOrgs(who)
		if orgs == nil {
			return b.Tuning(mon.Detector.Rules()), nil
		}
		return b.TuningFor(mon.Detector.Rules(), func(o string) bool { return orgs[o] }), nil
	case OpBlueExerciseSave:
		if r.Exercise == nil {
			return nil, errors.New("blue.exercise.save: an exercise is required")
		}
		if err := s.mayRead(ctx, who, r.Exercise.Org); err != nil {
			return nil, err
		}
		if prev, ok := b.Exercise(r.Exercise.ID); ok {
			if err := s.mayRead(ctx, who, prev.Org); err != nil {
				return nil, err
			}
		}
		return b.SaveExercise(ctx, *r.Exercise, who) // refuses a change of organization
	case OpBlueExerciseList:
		list := b.Exercises()
		if orgs := s.readableOrgs(who); orgs != nil {
			kept := list[:0]
			for _, x := range list {
				if orgs[x.Org] {
					kept = append(kept, x)
				}
			}
			list = kept
		}
		return list, nil
	case OpBlueExerciseEvaluate:
		x, ok := b.Exercise(r.ID)
		if !ok {
			return nil, fmt.Errorf("blue.exercise.evaluate: unknown exercise %q", r.ID)
		}
		if err := s.mayRead(ctx, who, x.Org); err != nil {
			return nil, err
		}
		lr, err := s.readLedger(x.Org, x.Start, x.End.Add(improve.DetectionGrace))
		if err != nil {
			return nil, err
		}
		return b.Evaluate(ctx, r.ID, lr.alerts, mon.Detector.Rules(), who)
	case OpBlueScenarioSave:
		if s.cases == nil {
			return nil, errors.New("blue.scenario.save: investigation cases are not available")
		}
		// The evidence of a case is its client's data: only who may read
		// the case's organization turns it into a scenario.
		c, ok := s.cases.Get(r.Case)
		if !ok {
			return nil, cases.ErrUnknownCase
		}
		if err := s.mayRead(ctx, who, c.Org); err != nil {
			return nil, err
		}
		if prev, ok := s.scenario(b, r.ID); ok {
			if err := s.mayRead(ctx, who, prev.Org); err != nil {
				return nil, err
			}
		}
		evs, err := s.cases.Content(r.Case, r.Artifact)
		if err != nil {
			return nil, err
		}
		return b.SaveScenario(ctx, r.ID, r.Title, evs, r.Expect, r.Forbid, who)
	case OpBlueScenarioList:
		return s.readableScenarios(b, who), nil
	case OpBlueRegress:
		reg, err := b.Regress(ctx, mon.Detector.Ruleset(), s.intelSet(), who)
		if err != nil || s.readableOrgs(who) == nil {
			return reg, err
		}
		mine := map[string]bool{}
		for _, sc := range s.readableScenarios(b, who) {
			mine[sc.ID] = true
		}
		kept := []improve.ScenarioResult{}
		reg.Passed, reg.Failed = 0, 0
		for _, x := range reg.Results {
			if !mine[x.Scenario] {
				continue
			}
			kept = append(kept, x)
			if x.Pass {
				reg.Passed++
			} else {
				reg.Failed++
			}
		}
		reg.Results = kept
		return reg, nil
	case OpBlueReport:
		return s.blueReport(ctx, b, mon.Detector, r, who)
	}
	return nil, errors.New("unknown improvement operation")
}

func (s *Server) scenario(b *improve.Book, id string) (improve.Scenario, bool) {
	for _, sc := range b.Scenarios() {
		if sc.ID == id {
			return sc, true
		}
	}
	return improve.Scenario{}, false
}

// readableScenarios are the scenarios of the organizations who may read
// (a scenario saved before it carried its organization: administrators
// only).
func (s *Server) readableScenarios(b *improve.Book, who string) []improve.Scenario {
	list := b.Scenarios()
	orgs := s.readableOrgs(who)
	if orgs == nil {
		return list
	}
	kept := list[:0]
	for _, sc := range list {
		if sc.Org != "" && orgs[sc.Org] {
			kept = append(kept, sc)
		}
	}
	return kept
}

// ledgerRead is what a report or an evaluation takes from the ledger.
type ledgerRead struct {
	alerts    []improve.AlertRecord
	accepted  int
	responses map[string]int
	contained []improve.Milestone // responses executed, by alert
}

// readLedger reads the verified ledger for one organization and period:
// alerts (blue.alert), accepted events (blue.ingest), response steps. The
// caller holds the exclusive operation lock (like verify).
func (s *Server) readLedger(org string, from, to time.Time) (ledgerRead, error) {
	out := ledgerRead{responses: map[string]int{}}
	pemData, err := readBounded(s.app.PubPath)
	if err != nil {
		return out, err
	}
	pubs, err := audit.ParseLedgerKeysPEM(pemData)
	if err != nil {
		return out, err
	}
	respAlert := map[string]string{} // response (request) ID -> alert ID, from the plans
	orgOf := map[string]string{}
	mandateOrg := func(id string) string {
		if o, ok := orgOf[id]; ok {
			return o
		}
		o := ""
		if m, err := s.app.Mandates.Mandate(context.Background(), id); err == nil {
			o = m.OrgID
		}
		orgOf[id] = o
		return o
	}
	_, err = audit.ReadVerified(s.app.Dir, pubs, nil, func(e audit.Entry) error {
		ev := e.Event
		if ev.Time.Before(from) || ev.Time.After(to) {
			return nil
		}
		switch {
		case ev.Kind == detect.JournalAlert && ev.Data["org"] == org:
			var attack []string
			if a := ev.Data["attack"]; a != "" {
				attack = strings.Split(a, ",")
			}
			rec := improve.AlertRecord{ID: ev.Data["alert"], Rule: ev.Data["rule"], Org: org,
				Severity: ev.Data["severity"], Attack: attack, At: ev.Time}
			if ls, err := time.Parse(time.RFC3339Nano, ev.Data["last_seen"]); err == nil {
				rec.LastEvent = ls
			}
			out.alerts = append(out.alerts, rec)
		case ev.Kind == "blue.ingest" && ev.Data["org"] == org:
			n, _ := strconv.Atoi(ev.Data["accepted"])
			out.accepted += n
		case strings.HasPrefix(ev.Kind, "blue.response.") && ev.MandateID != "" && mandateOrg(ev.MandateID) == org:
			out.responses[strings.TrimPrefix(ev.Kind, "blue.response.")]++
			if ev.Kind == respond.JournalPlanned && ev.Data["response"] != "" {
				respAlert[ev.Data["response"]] = ev.Data["alert"]
			}
		case ev.Kind == "execution.finish" && ev.RequestID != "" && respAlert[ev.RequestID] != "":
			// The response was executed by the orchestrator: contained.
			out.contained = append(out.contained, improve.Milestone{Alert: respAlert[ev.RequestID], At: ev.Time})
		}
		return nil
	})
	if err != nil {
		return out, fmt.Errorf("reading the ledger: %w", err)
	}
	return out, nil
}

// blueReport builds the periodic report from the verified ledger and the
// books in use, journals it (who, organization, period, digest) and
// returns it.
func (s *Server) blueReport(ctx context.Context, b *improve.Book, det *detect.Engine, r BlueImproveRequest, who string) (any, error) {
	if r.Org == "" {
		return nil, errors.New("blue.report: an organization is required")
	}
	if err := s.mayRead(ctx, who, r.Org); err != nil {
		return nil, err
	}
	now := s.clock.Now().UTC()
	if r.To.IsZero() {
		r.To = now
	}
	if r.From.IsZero() {
		r.From = r.To.Add(-30 * 24 * time.Hour)
	}
	if !r.To.After(r.From) || r.To.Sub(r.From) > 366*24*time.Hour {
		return nil, errors.New("blue.report: the period must end after it starts and last at most a year")
	}
	lr, err := s.readLedger(r.Org, r.From, r.To)
	if err != nil {
		return nil, err
	}
	in := improve.ReportInput{Org: r.Org, From: r.From, To: r.To, Alerts: lr.alerts, Responses: lr.responses,
		Rules: det.Rules(), Ingested: lr.accepted, Contained: lr.contained}
	if s.cases != nil {
		for _, c := range s.cases.List(r.Org, "") {
			full, _ := s.cases.Get(c.ID)
			for _, a := range full.Alerts {
				in.Acknowledged = append(in.Acknowledged, improve.Milestone{Alert: a, At: c.Opened})
				if c.Status == cases.StatusClosed {
					in.Recovered = append(in.Recovered, improve.Milestone{Alert: a, At: c.Updated})
				}
			}
			if !c.Opened.Before(r.From) && !c.Opened.After(r.To) {
				in.Cases.Opened++
			}
			if c.Status == cases.StatusClosed && !c.Updated.Before(r.From) && !c.Updated.After(r.To) {
				in.Cases.Closed++
			}
			if c.Status != cases.StatusClosed {
				in.Cases.StillOpen++
			}
		}
	}
	rep := b.Report(in, now)
	canon, err := json.Marshal(rep)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(canon)
	res := BlueReportResult{Report: rep, Digest: hex.EncodeToString(sum[:])}
	if err := s.journal(ctx, improve.JournalReport, "", "", who, map[string]string{
		"org": r.Org, "from": r.From.Format(time.RFC3339), "to": r.To.Format(time.RFC3339), "digest": res.Digest}); err != nil {
		return nil, errors.Join(errors.New("report not journaled, nothing shown"), err)
	}
	if r.Text {
		res.Text = rep.Text()
	}
	return res, nil
}
