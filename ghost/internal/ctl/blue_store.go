// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package ctl

import (
	"context"
	"errors"
	"fmt"
	"github.com/SamGhosted/SENTINEL/ghost/internal/audit"
	"path/filepath"
	"strconv"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/monitor"
	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/store"
)

// OpBlueQuery queries the durable event store (palier D1).
const OpBlueQuery = "blue.query"

// JournalBlueQuery records a query of the event store: it shows client data.
const JournalBlueQuery = "blue.query"

// StoreSubdir is the event store inside the data directory.
const StoreSubdir = "blue-events"

// WorldBlueStore configures the durable event store. It is on by default
// when the blue module is; zero values keep the defaults.
type WorldBlueStore struct {
	Disabled       bool `json:"disabled,omitempty"`        // keep events in memory only
	RetentionDays  int  `json:"retention_days,omitempty"`  // default 30, at most 3650
	MaxGigabytes   int  `json:"max_gigabytes,omitempty"`   // default 10, at most 16384
	SegmentEvents  int  `json:"segment_events,omitempty"`  // default 50000, at most 1000000
	SegmentMinutes int  `json:"segment_minutes,omitempty"` // default 60, at most 1440
}

func (w *WorldBlueStore) config(dir string) store.Config {
	c := store.Config{Dir: dir}
	if w == nil {
		return c
	}
	c.MaxAge = time.Duration(w.RetentionDays) * 24 * time.Hour
	c.MaxBytes = int64(w.MaxGigabytes) << 30
	c.SegmentEvents = w.SegmentEvents
	c.SegmentSpan = time.Duration(w.SegmentMinutes) * time.Minute
	return c
}

// check validates the bounds before any conversion (a huge value must not
// wrap into a valid-looking one).
func (w *WorldBlueStore) check() error {
	switch {
	case w.RetentionDays < 0 || w.RetentionDays > int(store.MaxMaxAge/(24*time.Hour)):
		return fmt.Errorf("world: blue: store: retention_days must be between 1 and %d", int(store.MaxMaxAge/(24*time.Hour)))
	case w.MaxGigabytes < 0 || int64(w.MaxGigabytes) > store.MaxMaxBytes>>30:
		return fmt.Errorf("world: blue: store: max_gigabytes must be between 1 and %d", store.MaxMaxBytes>>30)
	case w.SegmentEvents < 0 || w.SegmentEvents > store.MaxSegmentEvents:
		return fmt.Errorf("world: blue: store: segment_events must be between 1 and %d", store.MaxSegmentEvents)
	case w.SegmentMinutes < 0 || w.SegmentMinutes > int(store.MaxSegmentSpan/time.Minute):
		return fmt.Errorf("world: blue: store: segment_minutes must be between 1 and %d", int(store.MaxSegmentSpan/time.Minute))
	}
	return nil
}

// openStore opens the event store of the instance, unless disabled.
func (s *Server) openStore(ctx context.Context, cfg *WorldBlue) (*store.Store, error) {
	if cfg.Store != nil && cfg.Store.Disabled {
		return nil, nil
	}
	sc := cfg.Store.config(filepath.Join(s.cfg.DataDir, StoreSubdir))
	sc.Journal, sc.Clock = s.blueJournal, s.clock
	st, err := store.Open(ctx, sc)
	if err != nil {
		return nil, fmt.Errorf("ctl: blue module: event store: %w", err)
	}
	return st, nil
}

// warmCorrelator replays the stored events of the correlation window into
// the correlator after a restart. Only the correlator: replaying into the
// detection engine would raise again the alerts already raised.
func warmCorrelator(ctx context.Context, st *store.Store, corr *monitor.Correlator, now time.Time) (int, error) {
	evs, err := st.Recent(ctx, now.Add(-corr.Window()), 200_000)
	if err != nil {
		return 0, err
	}
	for _, e := range evs {
		corr.Observe(e)
	}
	return len(evs), nil
}

// BlueQueryRequest is a query of the event store.
type BlueQueryRequest = store.Query

// blueQuery runs a query and journals it (who, organization, period,
// number of events) before returning anything.
func (s *Server) blueQuery(ctx context.Context, who string, q BlueQueryRequest) (any, error) {
	if _, err := s.requireBlue(ctx, who); err != nil {
		return nil, err
	}
	if who == "" {
		return nil, errors.New("blue.query needs the identity of who queries (-as)")
	}
	if s.store == nil {
		return nil, errors.New("blue.query: the event store is disabled (world.json blue.store)")
	}
	if err := s.mayRead(ctx, who, q.Org); err != nil {
		return nil, err
	}
	res, err := s.store.Query(ctx, q)
	if err != nil {
		return nil, err
	}
	data := map[string]string{"org": q.Org, "events": strconv.Itoa(len(res.Events)), "truncated": strconv.FormatBool(res.Truncated)}
	if !q.From.IsZero() {
		data["from"] = q.From.UTC().Format(time.RFC3339)
	}
	if !q.To.IsZero() {
		data["to"] = q.To.UTC().Format(time.RFC3339)
	}
	if err := s.journal(ctx, JournalBlueQuery, "", "", who, data); err != nil {
		return nil, errors.Join(errors.New("query not journaled, nothing shown"), err)
	}
	return res, nil
}

// storeMaintenance is the period of the store's upkeep (sealing a segment
// whose span is over, retention) when no event arrives.
const storeMaintenance = 5 * time.Minute

// MaintainStore runs the store's upkeep once (under the operation lock:
// it journals seals and expiries). Without a store, it does nothing.
func (s *Server) MaintainStore(ctx context.Context) error {
	s.op.RLock()
	defer s.op.RUnlock()
	if s.store == nil {
		return nil
	}
	return s.store.Maintain(ctx) // an error is also in blue.status
}

func (s *Server) runStoreMaintenance(ctx context.Context) {
	defer s.connWG.Done()
	for {
		_ = s.MaintainStore(ctx)
		if !sleepCtx(ctx, storeMaintenance) {
			return
		}
	}
}

// silenceCheck is the period of the visibility-loss check (§10.1,
// scenario 4): a silent source is reported within this delay after its own
// silence delay.
const silenceCheck = time.Minute

// CheckSilence runs the visibility-loss check once (under the operation
// lock: it journals alerts). Without the blue module, it does nothing.
func (s *Server) CheckSilence(ctx context.Context) ([]string, error) {
	s.op.RLock()
	defer s.op.RUnlock()
	if s.blue == nil {
		return nil, nil
	}
	return s.blue.CheckSilence(ctx, s.clock.Now().UTC())
}

func (s *Server) runSilenceWatch(ctx context.Context) {
	defer s.connWG.Done()
	for sleepCtx(ctx, silenceCheck) {
		_, _ = s.CheckSilence(ctx) // a pending alert is retried at the next check
		_ = s.RecordHealth()       // a failed save is retried at the next check
	}
}

// ReconcileEmergency copies the records of the emergency journal into the
// ledger (under the operation lock, like every ledger write). It returns
// how many were copied.
func (s *Server) ReconcileEmergency(ctx context.Context) (int, error) {
	s.op.RLock()
	defer s.op.RUnlock()
	if s.app == nil || s.app.Emergency == nil || s.app.Emergency.PendingCount() == 0 {
		return 0, nil
	}
	done, err := s.app.Emergency.Reconcile(ctx, func(ctx context.Context, ev audit.Event) error {
		_, err := s.app.Ledger.Append(ctx, ev)
		return err
	}, s.clock.Now().UTC())
	return len(done), err
}

func (s *Server) runEmergencyReconcile(ctx context.Context) {
	defer s.connWG.Done()
	for sleepCtx(ctx, silenceCheck) {
		_, _ = s.ReconcileEmergency(ctx) // retried at the next period
	}
}
