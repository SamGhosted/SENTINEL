// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package ctl

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/capacity"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/detect"
	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/intel"
	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/investigate"
	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/monitor"
	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/notify"
	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/respond"
	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/store"
	"github.com/SamGhosted/SENTINEL/ghost/internal/finding"
	"github.com/SamGhosted/SENTINEL/ghost/internal/modules"
	"github.com/SamGhosted/SENTINEL/ghost/internal/modules/blue"
	"github.com/SamGhosted/SENTINEL/ghost/internal/policy"
	"github.com/SamGhosted/SENTINEL/ghost/internal/remediation"
)

// Operations of the blue module.
const (
	OpBlueIngest = "blue.ingest"
	OpBlueStatus = "blue.status"
	OpBlueAlerts = "blue.alerts"
)

// JournalBlueStarted is the ledger entry written when monitoring starts.
const JournalBlueStarted = "blue.monitor.started"

// BlueIngestRequest is one batch pushed by a forwarder: each record is a JSON
// object in the GHOST normalized event format (docs/ghost/BLUE-SOCLE.md).
// Records are untrusted and validated one by one.
type BlueIngestRequest struct {
	Source  string            `json:"source"`
	Records []json.RawMessage `json:"records"`
}

// BlueStatus is the answer of "blue.status".
type BlueStatus struct {
	Sources                  []monitor.SourceStats   `json:"sources"`
	Correlation              monitor.CorrelatorStats `json:"correlation"`
	CorrelationWindowSeconds int64                   `json:"correlation_window_seconds"`
	Detection                detect.EngineStats      `json:"detection"`
	Response                 BlueResponseStatus      `json:"response"`
	Store                    *store.Stats            `json:"store,omitempty"` // nil: disabled, or hidden (Scope "orgs")
	Connectors               []ConnectorStatus       `json:"connectors"`
	Intel                    []intel.Stats           `json:"intel"`
	Notify                   []notify.Stats          `json:"notify"`
	// Scope is "instance" (every client: an instance administrator, or a
	// single-client instance) or "orgs": an analyst sees the sources and
	// connectors of the organizations it may read, and not the counters
	// computed over every client (store, correlation, detection, response,
	// notifications), which stay at zero (review D16 of palier D).
	Scope string `json:"scope"`
}

// BlueAlertsRequest selects alerts for "blue.alerts" (newest first).
type BlueAlertsRequest struct {
	MinSeverity string `json:"min_severity,omitempty"` // default: every severity
	Limit       int    `json:"limit,omitempty"`        // default 100, at most 1000
}

// anyEngaged reads every kill switch store; a read error or any engaged
// store stops (the same rule as the rest of the core).
type anyEngaged []policy.KillSwitch

func (ks anyEngaged) Engaged(ctx context.Context, orgID string) (bool, error) {
	for _, k := range ks {
		if on, err := k.Engaged(ctx, orgID); err != nil || on {
			return on, err
		}
	}
	return false, nil
}

// startBlue builds the monitoring base when the blue module is enabled and
// available. It shares the foundations of the instance: the mandate book,
// the asset store, the kill switches and the ledger. Its start is journaled;
// if the ledger cannot record it, the server does not start (fail closed).
func (s *Server) startBlue(ctx context.Context, world World, warn func(string)) error {
	if !s.mods.Has(modules.Blue) {
		if world.Blue != nil {
			warn("world.json declares a blue section but the blue module is not enabled: it is ignored")
		}
		return nil
	}
	if s.modState[modules.Blue] != nil {
		return nil
	}
	cfg := world.Blue
	if cfg == nil {
		cfg = &WorldBlue{}
	}
	minutes := func(n int) time.Duration { return time.Duration(n) * time.Minute }
	rules, err := cfg.ruleset()
	if err != nil {
		return err
	}
	s.blueAdmins = map[string]bool{}
	for _, a := range world.InstanceAdmins {
		if n, ok := policy.NormalizeSubject(a); ok {
			s.blueAdmins[n] = true
		}
	}
	// Validated once at start-up, before the engines were built: the
	// responder plans and the engine applies the same choices.
	respSettings := s.respSet
	var responder *respond.Responder
	if respSettings != nil {
		getenv := s.cfg.Getenv
		if getenv == nil {
			getenv = os.Getenv
		}
		tickets, terr := remediation.TicketsFromEnv(getenv, s.clock.Now)
		if terr != nil {
			return fmt.Errorf("ctl: blue module: %w", terr)
		}
		rc := respond.Config{
			Settings: *respSettings, Journal: s.blueJournal, Submit: s.blueSubmit, Guard: s.guard, Clock: s.clock,
			Authorize: s.blueMaySubmit,
		}
		if tickets != nil {
			rc.Ticket = responseTicket(tickets)
			s.tickets = tickets
		}
		responder, err = respond.NewResponder(rc)
		if err != nil {
			return fmt.Errorf("ctl: blue module: %w", err)
		}
	}
	st, err := s.openStore(ctx, cfg)
	if err != nil {
		return err
	}
	var batchStore monitor.BatchStore
	var startSeq uint64
	if st != nil {
		batchStore, startSeq = st, st.LastSeq()
	}
	closeStore := func() {
		if st != nil {
			_ = st.Close()
		}
	}
	if err := s.loadAnalysts(cfg); err != nil {
		closeStore()
		return err
	}
	notifier, err := s.buildNotifier(cfg, warn)
	if err != nil {
		closeStore()
		return err
	}
	var emitters []detect.Emitter
	if s.oncall != nil {
		emitters = append(emitters, s.oncall)
	}
	if notifier != nil {
		emitters = append(emitters, notifier)
		prev := closeStore
		closeStore = func() { notifier.Close(); prev() }
	}
	series, err := newSeries(cfg)
	if err != nil {
		closeStore()
		return fmt.Errorf("ctl: blue module: %w", err)
	}
	capProbes, capPeriod, err := buildCapacity(cfg.Capacity, sourceIDs(cfg))
	if err != nil {
		closeStore()
		return fmt.Errorf("ctl: blue module: %w", err)
	}
	capChannels, err := s.capacityChannels(cfg.Capacity)
	if err != nil {
		closeStore()
		return fmt.Errorf("ctl: blue module: %w", err)
	}
	var capTracker *capacity.Tracker
	sinks := []monitor.Sink{series}
	if len(capProbes) > 0 {
		capTracker = capacity.NewTracker(func() time.Time { return s.clock.Now() })
		sinks = append(sinks, capTracker)
		emitters = append(emitters, capTracker) // last: sees alerts once journaled and delivered
	}
	silenceAfter, silenceBySrc := cfg.silence()
	mon, err := blue.Module{}.NewMonitor(blue.MonitorConfig{
		SilenceAfter: silenceAfter, SilenceBySource: silenceBySrc,
		Emitters:  emitters,
		Detection: rules,
		Responder: responder,
		Collector: monitor.Config{
			Store:    batchStore,
			StartSeq: startSeq,
			Clock:    s.clock,
			Limits:   monitor.Limits{MaxAge: minutes(cfg.MaxEventAgeMinutes)},
			Mandates: s.app.Mandates,
			Assets:   s.app.Stores,
			Kill:     anyEngaged{s.app.ApprovalData, s.app.Stores},
			Journal:  s.blueJournal,
			Sources:  cfg.specs(),
			Sinks:    sinks,
		},
		Correlation: monitor.CorrelatorConfig{Window: minutes(cfg.CorrelationWindowMinutes)},
	})
	if err != nil {
		closeStore()
		return fmt.Errorf("ctl: blue module: %w", err)
	}
	warmed, learned, learnTruncated := 0, 0, false
	if st != nil {
		if warmed, err = warmCorrelator(ctx, st, mon.Correlator, s.clock.Now().UTC()); err != nil {
			closeStore()
			return fmt.Errorf("ctl: blue module: event store: %w", err)
		}
		if learned, learnTruncated, err = warmBaselines(ctx, st, mon.Detector, s.clock.Now().UTC()); err != nil {
			closeStore()
			return fmt.Errorf("ctl: blue module: event store: %w", err)
		}
		if learnTruncated {
			warn(fmt.Sprintf("blue detection: only the oldest %d stored events restored the behavioural baselines", learned))
		}
		if n, truncated, err := warmSeries(ctx, st, series, s.clock.Now().UTC()); err != nil {
			closeStore()
			return fmt.Errorf("ctl: blue module: event store: %w", err)
		} else if truncated {
			warn(fmt.Sprintf("blue time series: only the oldest %d stored events rebuilt them", n))
		}
	} else {
		warn("the blue event store is disabled: events are kept in memory only and lost at restart")
	}
	sources := mon.Collector.Sources()
	// A4: the sources' counters and last events of the previous runs; the
	// silence of a source is counted from its last event, not from the
	// restart.
	health, err := openHealth(healthPath(s.cfg.DataDir), s.clock.Now().UTC())
	if err != nil {
		closeStore()
		return fmt.Errorf("ctl: blue module: source health: %w", err)
	}
	mon.SetPriorLast(health.priorLast())
	if len(sources) == 0 {
		warn("module blue is enabled but declares no monitoring source: nothing can be ingested")
	}
	data := map[string]string{
		"sources":                    strings.Join(sources, ","),
		"correlation_window_seconds": strconv.FormatInt(int64(mon.Correlator.Window()/time.Second), 10),
		"detection_rules":            strconv.Itoa(len(mon.Detector.Rules())),
		"detection_ruleset":          mon.Detector.Digest(),
	}
	if respSettings != nil {
		data["response_plays"] = strconv.Itoa(len(responder.Plays()))
		data["response_executor"] = s.blueResponseStatus("").Executor
	}
	if st != nil {
		data["store_last_seq"] = strconv.FormatUint(st.LastSeq(), 10)
		data["store_warmed_events"] = strconv.Itoa(warmed)
		data["detect_learned_events"] = strconv.Itoa(learned)
	} else {
		data["store"] = "disabled"
	}
	if cfg.Detection != nil {
		if err := s.startIntel(ctx, mon.Detector, cfg.Detection.Intel, warn); err != nil {
			closeStore()
			return fmt.Errorf("ctl: blue module: %w", err)
		}
	}
	data["attack_techniques"] = strconv.Itoa(len(detect.CoverageOf(mon.Detector.Rules()).Techniques))
	hunts, err := s.openHunts(st)
	if err != nil {
		closeStore()
		return fmt.Errorf("ctl: blue module: %w", err)
	}
	data["hunts"] = strconv.Itoa(len(hunts.List("", true)))
	caseBook, err := s.openCases()
	if err != nil {
		_ = hunts.Close()
		closeStore()
		return fmt.Errorf("ctl: blue module: %w", err)
	}
	data["cases"] = strconv.Itoa(len(caseBook.List("", "")))
	imp, err := s.openImprove()
	if err != nil {
		_ = hunts.Close()
		_ = caseBook.Close()
		closeStore()
		return fmt.Errorf("ctl: blue module: %w", err)
	}
	closeAll := func() {
		_ = hunts.Close()
		_ = caseBook.Close()
		_ = imp.Close()
		closeStore()
	}
	data["regression_scenarios"] = strconv.Itoa(len(imp.Scenarios()))
	if err := s.journal(ctx, JournalBlueStarted, "", "", actor, data); err != nil {
		closeAll()
		return fmt.Errorf("ctl: blue module: start not journaled: %w", err)
	}
	if err := s.startRegression(ctx, imp, mon.Detector, warn); err != nil {
		closeAll()
		return fmt.Errorf("ctl: blue module: %w", err)
	}
	s.capTracker, s.capProbes, s.capPeriod, s.capChannels = capTracker, capProbes, capPeriod, capChannels
	s.blue, s.store, s.hunts, s.cases, s.improve, s.notifier, s.series, s.health = mon, st, hunts, caseBook, imp, notifier, series, health
	s.investigator = &investigate.Investigator{
		Correlator: mon.Correlator, Alerts: mon.Alerts, Responder: mon.Responder, Assessments: s.assessments,
		Collector: mon.Collector, Detector: mon.Detector, Guard: s.guard,
	}
	return nil
}

func (s *Server) blueJournal(ctx context.Context, kind, mandateID, who string, data map[string]string) error {
	return s.journal(ctx, kind, mandateID, "", who, data)
}

// requireBlue is the access control of every blue operation: the refusal of
// a disabled or unavailable module is journaled (RequireModule). It also
// journals any emergency stop the ledger could not record before.
func (s *Server) requireBlue(ctx context.Context, who string) (*blue.Monitor, error) {
	if err := s.RequireModule(ctx, modules.Blue, "", "", who); err != nil {
		return nil, err
	}
	_ = s.guard.RetryJournal(ctx) // best effort; the stop is in force either way
	if s.blue == nil {
		return nil, errors.New("blue module: monitoring is not running")
	}
	return s.blue, nil
}

func (s *Server) blueIngest(ctx context.Context, who string, r BlueIngestRequest) (any, error) {
	mon, err := s.requireBlue(ctx, who)
	if err != nil {
		return nil, err
	}
	if who == "" {
		return nil, errors.New("blue.ingest needs the identity of the forwarder (-as)")
	}
	records := make([][]byte, len(r.Records))
	for i, rec := range r.Records {
		records[i] = rec
	}
	res, err := mon.Ingest(ctx, r.Source, who, records)
	if err != nil && !errors.Is(err, blue.ErrAlertsPending) && !errors.Is(err, blue.ErrResponsesPending) {
		return nil, err // refused batch: nothing was processed
	}
	return res, err // with pending alerts, the batch result still holds
}

func (s *Server) blueAlerts(ctx context.Context, who string, r BlueAlertsRequest) (any, error) {
	mon, err := s.requireBlue(ctx, who)
	if err != nil {
		return nil, err
	}
	min := detect.Severity(0)
	if r.MinSeverity != "" {
		if min, err = detect.ParseSeverity(r.MinSeverity); err != nil {
			return nil, err
		}
	}
	if r.Limit < 0 || r.Limit > 1000 {
		return nil, errors.New("blue.alerts: limit must be between 1 and 1000")
	}
	if r.Limit == 0 {
		r.Limit = 100
	}
	// Alerts still waiting for the ledger are delivered first; if they
	// cannot be, the listing says so rather than hiding them.
	_, _, ferr := mon.FlushAlerts(ctx)
	list := mon.Alerts.List(min, 0)
	if orgs := s.readableOrgs(who); orgs != nil {
		kept := list[:0]
		for _, a := range list {
			if orgs[a.Org] {
				kept = append(kept, a)
			}
		}
		list = kept
	}
	if len(list) > r.Limit {
		list = list[:r.Limit]
	}
	return list, ferr
}

func (s *Server) notifyStats() []notify.Stats {
	if s.notifier == nil {
		return []notify.Stats{}
	}
	return s.notifier.Stats()
}

func (s *Server) blueStatus(ctx context.Context, who string) (any, error) {
	mon, err := s.requireBlue(ctx, who)
	if err != nil {
		return nil, err
	}
	st := BlueStatus{
		Sources:                  mon.Collector.Stats(),
		Correlation:              mon.Correlator.Stats(),
		CorrelationWindowSeconds: int64(mon.Correlator.Window() / time.Second),
		Detection:                mon.Detector.Stats(),
		Response:                 s.blueResponseStatus(who),
		Store:                    s.storeStats(),
		Connectors:               s.connectorStatus(),
		Intel:                    s.intelStats(),
		Notify:                   s.notifyStats(),
		Scope:                    "instance",
	}
	orgs := s.readableOrgs(who)
	if orgs == nil {
		return st, nil
	}
	// Multi-client: only the readable organizations' sources and their
	// connectors; no counter computed over every client.
	st.Scope = "orgs"
	sourceOrg := map[string]string{}
	kept := []monitor.SourceStats{}
	for _, x := range st.Sources {
		sourceOrg[x.Source] = x.Org
		if orgs[x.Org] {
			kept = append(kept, x)
		}
	}
	st.Sources = kept
	conns := []ConnectorStatus{}
	for _, c := range st.Connectors {
		if o, ok := sourceOrg[c.Source]; ok && orgs[o] {
			conns = append(conns, c)
		}
	}
	st.Connectors = conns
	st.Store, st.Correlation, st.Notify = nil, monitor.CorrelatorStats{}, []notify.Stats{}
	st.Detection = detect.EngineStats{RulesetDigest: st.Detection.RulesetDigest, Rules: []detect.RuleStats{}}
	st.Response.Stats = respond.Stats{}
	return st, nil
}

func (s *Server) storeStats() *store.Stats {
	if s.store == nil {
		return nil
	}
	st := s.store.Stats()
	return &st
}

// sourceIDs lists the declared blue sources.
func sourceIDs(cfg *WorldBlue) []string {
	out := make([]string, 0, len(cfg.Sources))
	for _, src := range cfg.Sources {
		out = append(out, src.ID)
	}
	return out
}

// responseTicket opens an ITSM ticket for an applied response (B26), with
// what was done, on what, until when and how it is undone.
func responseTicket(ts remediation.TicketSystem) func(context.Context, respond.Response) (string, error) {
	return func(ctx context.Context, r respond.Response) (string, error) {
		subject := ""
		if p, ok := respond.ProposalOf(r.Action); ok {
			subject = r.Request.Params[p.Param]
		}
		target := ""
		if len(r.Request.Targets) > 0 {
			target = r.Request.Targets[0]
		}
		t, err := ts.Create(ctx, remediation.Action{
			ID: r.ID, Scope: "blue.response", Engine: respond.EngineName, Target: target, Rule: r.Rule,
			Title: fmt.Sprintf("Réponse GHOST %s sur %s (alerte %s) — en vigueur jusqu'au %s, levée automatique",
				r.Action, subject, r.Alert, r.ExpiresAt.Format("2006-01-02 15:04 MST")),
			Severity: finding.High, Status: remediation.InProgress, Opened: r.Updated, Due: r.ExpiresAt,
		})
		if err != nil {
			return "", err
		}
		return t.System + ":" + t.Key, nil
	}
}
