// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package ctl

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/detect"
	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/intel"
	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/monitor"
	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/store"
	"github.com/SamGhosted/SENTINEL/ghost/internal/policy"
)

// Operations and ledger kinds of the intelligent detection (palier D3).
const (
	OpBlueCoverage    = "blue.coverage"
	OpBlueIntelReload = "blue.intel.reload"

	JournalIntelLoaded = "blue.intel.loaded"
	JournalIntelFailed = "blue.intel.failed"
)

// intelState is the indicator lists in use.
type intelState struct {
	mu    sync.Mutex
	specs []detect.IntelSpec
	stats []intel.Stats
	set   intel.Set // the lists in use (nil: none)
}

// intelSet returns the indicator lists in use, for a replay (D7).
func (s *Server) intelSet() detect.Indicators {
	s.intel.mu.Lock()
	defer s.intel.mu.Unlock()
	if s.intel.set == nil {
		return nil
	}
	return s.intel.set
}

func (s *Server) intelPath(p string) string {
	if filepath.IsAbs(p) {
		return p
	}
	return filepath.Join(s.cfg.DataDir, p)
}

// loadIntel reads every declared list. Any failure fails the whole load:
// the lists in use stay as they were (never a half-updated set).
func (s *Server) loadIntel(specs []detect.IntelSpec) (intel.Set, []intel.Stats, error) {
	set := intel.Set{}
	var stats []intel.Stats
	for _, sp := range specs {
		l, err := s.readIntel(sp)
		if err != nil {
			return nil, nil, fmt.Errorf("intel list %s: %w", sp.ID, err)
		}
		set[sp.ID] = l
		stats = append(stats, l.Stats())
	}
	return set, stats, nil
}

func (s *Server) readIntel(sp detect.IntelSpec) (*intel.List, error) {
	path := s.intelPath(sp.Path)
	// A list another local user could rewrite would let them blind the
	// detection or flood the analysts: refused like any state file.
	if err := checkPrivate(path, false); err != nil {
		return nil, err
	}
	f, err := os.Open(path) // #nosec G304 -- path chosen by the instance administrator
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	return intel.Parse(sp.ID, sp.Format, f, s.clock.Now().UTC())
}

// journalIntel records the lists about to be used, before they are.
func (s *Server) journalIntel(ctx context.Context, who string, stats []intel.Stats) error {
	for _, st := range stats {
		data := map[string]string{
			"list": st.List, "digest": st.Digest, "indicators": strconv.Itoa(st.Indicators()),
			"rejected": strconv.Itoa(st.Rejected), "unsupported": strconv.Itoa(st.Unsupported), "expired": strconv.Itoa(st.Expired),
		}
		if err := s.journal(ctx, JournalIntelLoaded, "", "", who, data); err != nil {
			return err
		}
	}
	return nil
}

// startIntel loads the lists at start-up; a list that cannot be read
// refuses the start (the instance must not believe it compares events
// with a list it does not have).
func (s *Server) startIntel(ctx context.Context, det *detect.Engine, specs []detect.IntelSpec, warn func(string)) error {
	if len(specs) == 0 {
		return nil
	}
	set, stats, err := s.loadIntel(specs)
	if err != nil {
		return err
	}
	for _, st := range stats {
		if st.Indicators() == 0 {
			warn(fmt.Sprintf("intel list %s holds no usable indicator (%d unreadable, %d unsupported, %d expired)",
				st.List, st.Rejected, st.Unsupported, st.Expired))
		}
	}
	if err := s.journalIntel(ctx, actor, stats); err != nil {
		return fmt.Errorf("intel lists not journaled: %w", err)
	}
	det.SetIntel(set)
	s.intel.mu.Lock()
	s.intel.specs, s.intel.stats, s.intel.set = specs, stats, set
	s.intel.mu.Unlock()
	return nil
}

// blueIntelReload reads the declared lists again (after the files were
// updated). Only an instance administrator may; the new lists are
// journaled before they are used; on any failure the lists in use stay.
func (s *Server) blueIntelReload(ctx context.Context, who string) (any, error) {
	mon, err := s.requireBlue(ctx, who)
	if err != nil {
		return nil, err
	}
	if n, ok := policy.NormalizeSubject(who); !ok || !s.blueAdmins[n] {
		return nil, errors.New("blue.intel.reload: only an instance administrator (world.json instance_admins) may reload the lists")
	}
	s.intel.mu.Lock()
	defer s.intel.mu.Unlock()
	if len(s.intel.specs) == 0 {
		return nil, errors.New("blue.intel.reload: no indicator list is declared (world.json blue.detection.intel)")
	}
	set, stats, err := s.loadIntel(s.intel.specs)
	if err != nil {
		jerr := s.journal(ctx, JournalIntelFailed, "", "", who, map[string]string{"reason": truncate(err.Error())})
		return nil, errors.Join(fmt.Errorf("blue.intel.reload: the lists in use are kept: %w", err), jerr)
	}
	if err := s.journalIntel(ctx, who, stats); err != nil {
		return nil, errors.Join(errors.New("blue.intel.reload: not journaled, the lists in use are kept"), err)
	}
	mon.Detector.SetIntel(set)
	s.intel.stats, s.intel.set = stats, set
	return stats, nil
}

func (s *Server) intelStats() []intel.Stats {
	s.intel.mu.Lock()
	defer s.intel.mu.Unlock()
	return append([]intel.Stats{}, s.intel.stats...)
}

// blueCoverage reports the MITRE ATT&CK coverage of the rules in use.
func (s *Server) blueCoverage(ctx context.Context, who string) (any, error) {
	mon, err := s.requireBlue(ctx, who)
	if err != nil {
		return nil, err
	}
	return detect.CoverageOf(mon.Detector.Rules()), nil
}

// warmBaselineLimit bounds the stored events replayed into the baselines at
// start-up.
const warmBaselineLimit = 5_000_000

// warmBaselines restores what the behavioural rules had learned, from the
// stored history of their horizon (the longest memory or learning time).
// It reports the events replayed and whether the bound stopped it.
func warmBaselines(ctx context.Context, st *store.Store, det *detect.Engine, now time.Time) (int, bool, error) {
	var horizon time.Duration
	for _, r := range det.Rules() {
		if h, ok := r.Baseline(); ok {
			horizon = max(horizon, h)
		}
	}
	if horizon == 0 {
		return 0, false, nil
	}
	n, truncated := 0, false
	err := st.Scan(ctx, now.Add(-horizon), func(e monitor.Event) bool {
		if n == warmBaselineLimit {
			truncated = true
			return false
		}
		det.Learn(e)
		n++
		return true
	})
	return n, truncated, err
}
