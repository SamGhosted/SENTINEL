// Package blue is the blue module, continuous defense (decision D18). It is
// activated independently of the red module (D21), behind the per-module
// access control of the instance.
//
// This version provides monitoring (palier C1: collection and correlation,
// internal/blue/monitor) and detection (palier C2: rules and alerts,
// internal/blue/detect), bound to the shared foundations of the instance
// (mandates, assets, kill switches, audit ledger). The module owns no
// assessment engine and modifies no monitored system; response is C3.
package blue

import (
	"context"
	"errors"
	"fmt"
	"io"

	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/detect"
	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/monitor"
	"github.com/SamGhosted/SENTINEL/ghost/internal/modules"
)

// Module implements modules.Module.
type Module struct{}

func (Module) Name() modules.Name { return modules.Blue }

// Engines is empty: monitoring is not an engine and never goes through the
// assessment path (it sends nothing to a monitored system).
func (Module) Engines() []string { return nil }

// Activate reports that the module can run.
func (Module) Activate() error { return nil }

// Monitor is the running blue pipeline: every accepted event goes to the
// correlator, then to the detection engine, then to any extra sink, in
// order. Alerts are journaled, then kept in Alerts and handed to the extra
// emitters.
type Monitor struct {
	Collector  *monitor.Collector
	Correlator *monitor.Correlator
	Detector   *detect.Engine
	Alerts     *detect.Store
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
	return &Monitor{Collector: col, Correlator: corr, Detector: det, Alerts: store}, nil
}

// IngestResult is what one batch produced.
type IngestResult struct {
	Batch         monitor.BatchResult `json:"batch"`
	Alerts        []detect.Alert      `json:"alerts"`         // alerts journaled and emitted after this batch
	PendingAlerts int                 `json:"pending_alerts"` // alerts still waiting for the ledger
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
	out.Alerts, err = m.FlushAlerts(ctx)
	out.PendingAlerts = m.Detector.Pending()
	return out, err
}

// FlushAlerts journals and emits the pending alerts.
func (m *Monitor) FlushAlerts(ctx context.Context) ([]detect.Alert, error) {
	alerts, err := m.Detector.Flush(ctx)
	if alerts == nil {
		alerts = []detect.Alert{}
	}
	if err != nil {
		return alerts, fmt.Errorf("%w: %w", ErrAlertsPending, err)
	}
	return alerts, nil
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
