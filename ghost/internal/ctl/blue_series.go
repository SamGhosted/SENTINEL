// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package ctl

import (
	"context"
	"errors"
	"strconv"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/metrics"
	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/monitor"
	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/store"
)

// Operations of the time series of the network operations view (E4).
const (
	OpBlueSeries     = "blue.series"
	OpBlueSeriesList = "blue.series.list"

	// JournalSeriesRead records a reading of a series: it names client
	// addresses and their traffic.
	JournalSeriesRead = "blue.series.read"
)

// seriesHorizon is how far back the series are rebuilt from the event
// store at start-up: the hour ring (the day ring older than that stays
// empty until it fills again).
const seriesHorizon = 30 * 24 * time.Hour

// newSeries builds the series store of the blue module.
func newSeries(cfg *WorldBlue) (*metrics.Store, error) {
	return metrics.New(metrics.Config{MaxSeries: cfg.MaxSeries})
}

// warmSeries rebuilds the series from the stored events of the horizon,
// within the same bound as the baselines.
func warmSeries(ctx context.Context, st *store.Store, m *metrics.Store, now time.Time) (int, bool, error) {
	n, truncated := 0, false
	err := st.Scan(ctx, now.Add(-seriesHorizon), func(e monitor.Event) bool {
		if n == warmBaselineLimit {
			truncated = true
			return false
		}
		m.Observe(e)
		n++
		return true
	})
	return n, truncated, err
}

func (s *Server) seriesStore(ctx context.Context, op, who string) (*metrics.Store, error) {
	if _, err := s.requireBlue(ctx, who); err != nil {
		return nil, err
	}
	if who == "" {
		return nil, errors.New(op + " needs the identity of who reads (-as)")
	}
	if s.series == nil {
		return nil, errors.New("blue time series are not available")
	}
	return s.series, nil
}

// blueSeries returns one series. Reading it is journaled before anything
// is shown, and limited to the organizations who may read.
func (s *Server) blueSeries(ctx context.Context, who string, q metrics.Query) (any, error) {
	m, err := s.seriesStore(ctx, OpBlueSeries, who)
	if err != nil {
		return nil, err
	}
	if err := s.mayRead(ctx, who, q.Org); err != nil {
		return nil, err
	}
	res, err := m.Get(q)
	if err != nil {
		return nil, err
	}
	data := map[string]string{"org": q.Org, "metric": q.Metric, "resolution": string(res.Resolution),
		"points": strconv.Itoa(len(res.Points)), "from": q.From.UTC().Format(time.RFC3339)}
	if err := s.journal(ctx, JournalSeriesRead, "", "", who, data); err != nil {
		return nil, errors.Join(errors.New("reading not journaled, nothing shown"), err)
	}
	return res, nil
}

// BlueSeriesListRequest filters the listing.
type BlueSeriesListRequest struct {
	Org string `json:"org,omitempty"`
}

// BlueSeriesList is the listing of the kept series and the store's
// counters.
type BlueSeriesList struct {
	Series []metrics.Info `json:"series"`
	Stats  metrics.Stats  `json:"stats"`
}

func (s *Server) blueSeriesList(ctx context.Context, who string, r BlueSeriesListRequest) (any, error) {
	m, err := s.seriesStore(ctx, OpBlueSeriesList, who)
	if err != nil {
		return nil, err
	}
	if r.Org != "" {
		if err := s.mayRead(ctx, who, r.Org); err != nil {
			return nil, err
		}
	}
	orgs := s.readableOrgs(who)
	keep := func(org string) bool { return (r.Org == "" || org == r.Org) && (orgs == nil || orgs[org]) }
	out := BlueSeriesList{Series: m.List(keep), Stats: m.Stats()}
	return out, nil
}
