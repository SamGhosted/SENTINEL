// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

// Package blue is the blue module, continuous defense (decision D18). It is
// activated independently of the red module (D21), behind the per-module
// access control of the instance.
//
// This version provides monitoring (palier C1: collection and correlation,
// internal/blue/monitor), detection (palier C2: rules and alerts,
// internal/blue/detect) and response (palier C3, internal/blue/respond),
// bound to the shared foundations of the instance (mandates, assets, kill
// switches, decision point, approvals, audit ledger). Its one engine,
// blue-response, applies defensive responses; it runs only through the
// authorized path of the core, like every engine.
package blue

import (
	"context"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/app"
	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/detect"
	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/monitor"
	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/respond"
	"github.com/SamGhosted/SENTINEL/ghost/internal/egress"
	"github.com/SamGhosted/SENTINEL/ghost/internal/finding"
	"github.com/SamGhosted/SENTINEL/ghost/internal/modules"
	"github.com/SamGhosted/SENTINEL/ghost/internal/orchestrator"
	"github.com/SamGhosted/SENTINEL/ghost/internal/policy"
)

// Module implements modules.Module. Response wires the response engine; a
// zero Module builds an engine that refuses everything (no guard, no
// executor: fail closed).
type Module struct {
	Response ResponseWiring
}

// ResponseWiring is what the response engine needs from the instance.
type ResponseWiring struct {
	// Guard is the emergency stop shared with the responder.
	Guard *respond.Guard
	// Executor builds the executor of the engine, given the egress
	// controller all its traffic must go through. Nil refuses every order.
	Executor func(*egress.Controller) respond.Executor
	// Settings are the administrator's validated response choices: the
	// engine applies nothing they do not enable. Nil refuses every order.
	Settings *respond.Settings
}

func (Module) Name() modules.Name { return modules.Blue }

// Engines lists the response engine. Monitoring and detection are not
// engines: they send nothing to a monitored system.
func (Module) Engines() []string { return []string{respond.EngineName} }

// Activate reports that the module can run.
func (Module) Activate() error { return nil }

// Register declares the response types to the decision point, at L5.
func (Module) Register(stores *policy.MemStore) { respond.Register(stores) }

// Factories builds the response engine.
func (m Module) Factories() []app.EngineFactory {
	return []app.EngineFactory{func(c *egress.Controller) orchestrator.Engine {
		var exec respond.Executor
		if m.Response.Executor != nil {
			exec = m.Response.Executor(c)
		}
		return respond.NewEngine(m.Response.Guard, exec, m.Response.Settings)
	}}
}

// Findings is empty: a response produces evidence of an action, not
// findings about a weakness.
func (Module) Findings() map[string]func([]byte) (finding.Batch, error) {
	return map[string]func([]byte) (finding.Batch, error){}
}

// Monitor is the running blue pipeline: every accepted event goes to the
// correlator, then to the detection engine, then to any extra sink, in
// order. Alerts are journaled, then kept in Alerts and handed to the extra
// emitters.
type Monitor struct {
	Collector  *monitor.Collector
	Correlator *monitor.Correlator
	Detector   *detect.Engine
	Alerts     *detect.Store
	// Responder plans and submits the responses of journaled alerts; nil
	// when the administrator configured none.
	Responder *respond.Responder

	silence      *detect.Silence
	silenceAfter time.Duration
	silenceBySrc map[string]time.Duration
	priorMu      sync.Mutex
	priorLast    map[string]time.Time // last batch per source before a restart (A4)
}

// MonitorConfig assembles a Monitor. Collector.Sinks are appended after the
// correlator and the detector; the detector journals through
// Collector.Journal.
type MonitorConfig struct {
	Collector   monitor.Config
	Correlation monitor.CorrelatorConfig
	Detection   detect.Ruleset
	// Emitters receive journaled alerts, after the alert store.
	Emitters []detect.Emitter
	// AlertsKept bounds the alert store (default 1000).
	AlertsKept int
	// Responder handles the journaled alerts (optional).
	Responder *respond.Responder
	// SilenceAfter is how long a source may deliver nothing before a
	// visibility-loss alert (0: detect.DefaultSilenceAfter); SilenceBySource
	// overrides it per source.
	SilenceAfter    time.Duration
	SilenceBySource map[string]time.Duration
}

// NewMonitor builds the pipeline. Every authorization input of the collector
// is required (see monitor.NewCollector).
func (Module) NewMonitor(cfg MonitorConfig) (*Monitor, error) {
	corr, err := monitor.NewCorrelator(cfg.Correlation)
	if err != nil {
		return nil, err
	}
	store := detect.NewStore(cfg.AlertsKept)
	det, err := detect.NewEngine(detect.Config{
		Ruleset: cfg.Detection, Journal: cfg.Collector.Journal,
		Emitters: append([]detect.Emitter{store}, cfg.Emitters...),
	})
	if err != nil {
		return nil, err
	}
	cc := cfg.Collector
	cc.Sinks = append([]monitor.Sink{corr, det}, cc.Sinks...)
	col, err := monitor.NewCollector(cc)
	if err != nil {
		return nil, err
	}
	start := time.Now().UTC()
	if cc.Clock != nil {
		start = cc.Clock.Now().UTC()
	}
	return &Monitor{
		Collector: col, Correlator: corr, Detector: det, Alerts: store, Responder: cfg.Responder,
		silence: detect.NewSilence(start), silenceAfter: cfg.SilenceAfter, silenceBySrc: cfg.SilenceBySource,
	}, nil
}

// IngestResult is what one batch produced.
type IngestResult struct {
	Batch         monitor.BatchResult `json:"batch"`
	Alerts        []detect.Alert      `json:"alerts"`              // alerts journaled and emitted after this batch
	PendingAlerts int                 `json:"pending_alerts"`      // alerts still waiting for the ledger
	Responses     []respond.Response  `json:"responses,omitempty"` // responses planned for those alerts
}

// ErrAlertsPending reports alerts raised but not yet journaled: they are
// kept and retried at the next batch or alert listing, never emitted
// without their ledger entry.
var ErrAlertsPending = errors.New("blue: alerts kept pending, the ledger did not record them")

// Ingest processes one batch, then journals and emits the alerts it raised
// (and any still pending). The batch result is returned even when alerts
// stay pending.
func (m *Monitor) Ingest(ctx context.Context, sourceID, actor string, records [][]byte) (IngestResult, error) {
	res, err := m.Collector.Ingest(ctx, sourceID, actor, records)
	if err != nil {
		return IngestResult{Batch: res, PendingAlerts: m.Detector.Pending()}, err
	}
	out := IngestResult{Batch: res}
	out.Alerts, out.Responses, err = m.FlushAlerts(ctx)
	out.PendingAlerts = m.Detector.Pending()
	return out, err
}

// ErrResponsesPending reports that planning the responses of journaled
// alerts failed (the ledger refused a plan): the alerts are kept by the
// responder and planned again at the next flush.
var ErrResponsesPending = errors.New("blue: responses not planned yet")

// FlushAlerts journals and emits the pending alerts, then hands those that
// were journaled to the responder. Only journaled alerts lead to responses.
func (m *Monitor) FlushAlerts(ctx context.Context) ([]detect.Alert, []respond.Response, error) {
	alerts, err := m.Detector.Flush(ctx)
	if alerts == nil {
		alerts = []detect.Alert{}
	}
	var errs []error
	if err != nil {
		errs = append(errs, fmt.Errorf("%w: %w", ErrAlertsPending, err))
	}
	var resps []respond.Response
	if m.Responder != nil {
		var rerr error
		resps, rerr = m.Responder.Handle(ctx, alerts)
		if rerr != nil {
			errs = append(errs, fmt.Errorf("%w: %w", ErrResponsesPending, rerr))
		}
	}
	return alerts, resps, errors.Join(errs...)
}

// CheckSilence raises a visibility-loss alert for every declared source
// that delivered nothing for too long, then journals and emits the alerts
// like any other (§10.1, scenario 4). It returns the sources reported now.
func (m *Monitor) CheckSilence(ctx context.Context, now time.Time) ([]string, error) {
	stats := m.Collector.Stats()
	m.priorMu.Lock()
	for i := range stats {
		// A source silent before a restart is still silent after it: its
		// silence counts from its last known batch, not from the restart.
		if p := m.priorLast[stats[i].Source]; stats[i].LastBatch.IsZero() && !p.IsZero() {
			stats[i].LastBatch = p
		}
	}
	m.priorMu.Unlock()
	silent := m.silence.Check(m.Detector, now.UTC(), stats, m.silenceAfter, m.silenceBySrc)
	_, _, err := m.FlushAlerts(ctx)
	return silent, err
}

// SetPriorLast gives the last batch time of each source before the
// instance restarted (kept by the source health record, A4).
func (m *Monitor) SetPriorLast(last map[string]time.Time) {
	m.priorMu.Lock()
	defer m.priorMu.Unlock()
	m.priorLast = map[string]time.Time{}
	for k, v := range last {
		m.priorLast[k] = v
	}
}

// SilenceDelay is how long source may stay silent before an alert.
func (m *Monitor) SilenceDelay(source string) time.Duration {
	if d, ok := m.silenceBySrc[source]; ok && d > 0 {
		return d
	}
	if m.silenceAfter > 0 {
		return m.silenceAfter
	}
	return detect.DefaultSilenceAfter
}

// Run pulls src like monitor.Collector.Run, and flushes the alerts after
// each batch. A batch refused because the mandate is inactive or stopped, or
// too large, is journaled and dropped; any other failure stops collection.
func (m *Monitor) Run(ctx context.Context, src monitor.Source) error {
	actor := "source:" + src.ID()
	for {
		batch, err := src.Next(ctx)
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		if _, err := m.Ingest(ctx, src.ID(), actor, batch); err != nil {
			droppable := errors.Is(err, monitor.ErrMandateInactive) || errors.Is(err, monitor.ErrStopped) || errors.Is(err, monitor.ErrBatchTooLarge)
			if droppable && !errors.Is(err, monitor.ErrRefusalNotJournaled) {
				continue
			}
			return err
		}
	}
}
