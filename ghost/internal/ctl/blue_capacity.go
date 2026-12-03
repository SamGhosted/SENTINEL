package ctl

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/capacity"
)

// WorldCapacity declares the continuous defensive capability probes (B40):
// each sends one benign marked syslog line through a relay of the client,
// and GHOST checks that it is ingested and detected within its deadline.
type WorldCapacity struct {
	// PeriodHours between two runs (default 168: weekly; at least 1).
	PeriodHours int             `json:"period_hours,omitempty"`
	Probes      []WorldCapProbe `json:"probes"`
}

// WorldCapProbe is one probe.
type WorldCapProbe struct {
	ID            string `json:"id"`
	Source        string `json:"source"`         // declared blue source expected to deliver it
	Rule          string `json:"rule,omitempty"` // rule that must alert; empty: ingestion only
	WithinSeconds int    `json:"within_seconds"` // deadline (at most 3600)
	Syslog        struct {
		Network string `json:"network"` // udp or tcp
		Addr    string `json:"addr"`    // relay host:port
		Host    string `json:"host"`    // asset named in the line
	} `json:"syslog"`
}

const capacityActor = "ghost.capacity"

// capacityDir holds the dated reports and the latest results.
func capacityDir(dataDir string) string { return filepath.Join(dataDir, "capacity") }

// buildCapacity validates the probes against the declared sources.
func buildCapacity(c *WorldCapacity, sources []string) ([]capacity.Probe, time.Duration, error) {
	if c == nil {
		return nil, 0, nil
	}
	known := map[string]bool{}
	for _, s := range sources {
		known[s] = true
	}
	period := 168 * time.Hour
	if c.PeriodHours != 0 {
		if c.PeriodHours < 1 || c.PeriodHours > 24*31 {
			return nil, 0, errors.New("capacity: period_hours must be between 1 and 744")
		}
		period = time.Duration(c.PeriodHours) * time.Hour
	}
	seen := map[string]bool{}
	var out []capacity.Probe
	for _, p := range c.Probes {
		if !known[p.Source] {
			return nil, 0, fmt.Errorf("capacity: probe %q: unknown source %q", p.ID, p.Source)
		}
		if seen[p.ID] {
			return nil, 0, fmt.Errorf("capacity: duplicate probe %q", p.ID)
		}
		seen[p.ID] = true
		trg := capacity.SyslogTrigger{Network: p.Syslog.Network, Addr: p.Syslog.Addr, Host: p.Syslog.Host}
		if err := trg.Check(); err != nil {
			return nil, 0, fmt.Errorf("capacity: probe %q: %w", p.ID, err)
		}
		out = append(out, capacity.Probe{ID: p.ID, Source: p.Source, ExpectRule: p.Rule,
			Within: time.Duration(p.WithinSeconds) * time.Second, Trigger: trg})
	}
	return out, period, nil
}

// RunCapacity runs every probe once, writes the dated report next to the
// previous ones and returns it.
func (s *Server) RunCapacity(ctx context.Context) (capacity.Report, error) {
	if s.capTracker == nil || len(s.capProbes) == 0 {
		return capacity.Report{}, errors.New("capacity: no probe declared")
	}
	journal := func(ctx context.Context, kind string, data map[string]string) error {
		s.op.RLock()
		defer s.op.RUnlock()
		return s.blueJournal(ctx, kind, "", capacityActor, data)
	}
	res, err := s.capTracker.RunAll(ctx, s.capProbes, journal)
	if err != nil {
		return capacity.Report{}, err
	}
	dir := capacityDir(s.cfg.DataDir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return capacity.Report{}, err
	}
	var prev []capacity.Result
	if b, err := os.ReadFile(filepath.Join(dir, "latest.json")); err == nil { // #nosec G304 -- GHOST's own data directory
		_ = json.Unmarshal(b, &prev)
	}
	rep := capacity.NewReport(s.clock.Now(), res, prev)
	b, err := json.MarshalIndent(rep, "", "  ")
	if err != nil {
		return rep, err
	}
	stamp := rep.Date.Format("2006-01-02T1504Z")
	if err := os.WriteFile(filepath.Join(dir, stamp+".json"), b, 0o600); err != nil {
		return rep, err
	}
	if err := os.WriteFile(filepath.Join(dir, stamp+".txt"), []byte(rep.Text()), 0o600); err != nil {
		return rep, err
	}
	lb, _ := json.Marshal(res)
	return rep, os.WriteFile(filepath.Join(dir, "latest.json"), lb, 0o600)
}

// runCapacity runs the probes on their period while the server runs.
func (s *Server) runCapacity(ctx context.Context) {
	defer s.connWG.Done()
	for sleepCtx(ctx, s.capPeriod) {
		_, _ = s.RunCapacity(ctx) // results and failures are journaled; retried next period
	}
}
