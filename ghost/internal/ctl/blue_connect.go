// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package ctl

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/SamGhosted/SENTINEL/ghost/internal/connsdk"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/connect"
	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/monitor"
	"github.com/SamGhosted/SENTINEL/ghost/internal/modules/blue"
)

// Ledger kinds of the connectors (palier D2).
const (
	JournalConnectorStarted = "blue.connector.started"
	JournalConnectorStopped = "blue.connector.stopped"
)

// ConnectorSubdir keeps, inside the data directory, where each file
// connector stopped (one "<source>.json" per connector).
const ConnectorSubdir = "blue-connectors"

// ConnectorStatus is the state of one connector in "blue.status".
type ConnectorStatus struct {
	Source     string        `json:"source"`
	Kind       connect.Kind  `json:"kind"`
	Spec       string        `json:"spec"` // description, never a secret
	Running    bool          `json:"running"`
	Stopped    string        `json:"stopped,omitempty"` // why it stopped
	Stats      connect.Stats `json:"stats"`
	PollErrors uint64        `json:"poll_errors,omitempty"`
	// PositionErrors counts the file positions that could not be saved
	// (a restart then reads some lines again: duplicates, not a loss).
	PositionErrors uint64 `json:"position_errors,omitempty"`
	// SDK is the health of a connector built on the connector SDK (B9).
	SDK *connsdk.Health `json:"sdk,omitempty"`
}

type connector struct {
	spec   connect.Spec
	src    monitor.Source
	stats  func() connect.Stats
	errs   func() uint64
	sdk    func() connsdk.Health
	closer io.Closer

	resume   *connect.FilePosition               // file: saved position, read at start-up
	position func() (connect.FilePosition, bool) // file: current position
	posErrs  atomic.Uint64

	mu      sync.Mutex
	running bool
	stopped string
}

func (c *connector) status() ConnectorStatus {
	c.mu.Lock()
	defer c.mu.Unlock()
	st := ConnectorStatus{Source: c.spec.Source, Kind: c.spec.Kind, Spec: c.spec.String(), Running: c.running, Stopped: c.stopped}
	if c.stats != nil {
		st.Stats = c.stats()
	}
	if c.errs != nil {
		st.PollErrors = c.errs()
	}
	st.PositionErrors = c.posErrs.Load()
	if c.sdk != nil {
		h := c.sdk()
		st.SDK = &h
	}
	return st
}

// loadConnectors reads the connectors from the environment at start-up.
// A malformed configuration, or a connector feeding an undeclared source,
// refuses the start; with the blue module off, they are ignored (warned).
func (s *Server) loadConnectors(warn func(string)) error {
	getenv := s.cfg.Getenv
	if getenv == nil {
		getenv = os.Getenv
	}
	specs, err := connect.FromEnv(getenv)
	if err != nil {
		return fmt.Errorf("ctl: blue connectors: %w", err)
	}
	if len(specs) == 0 {
		return nil
	}
	if s.blue == nil {
		warn("blue connectors are configured in the environment but the blue module is not running: they are ignored")
		return nil
	}
	declared := map[string]bool{}
	for _, id := range s.blue.Collector.Sources() {
		declared[id] = true
	}
	for _, sp := range specs {
		if !declared[sp.Source] {
			return fmt.Errorf("ctl: blue connectors: source %q is not declared in world.json blue.sources", sp.Source)
		}
		c := &connector{spec: sp}
		if sp.Kind == connect.KindFile {
			pos, err := s.readPosition(sp.Source)
			if err != nil {
				// Reading from the start gives duplicates, never a loss.
				warn(fmt.Sprintf("blue connector %s: saved position unreadable (%v): the file is read from its start", sp.Source, err))
			}
			c.resume = pos
		}
		s.connectors = append(s.connectors, c)
	}
	return nil
}

func (s *Server) positionPath(source string) string {
	return filepath.Join(s.cfg.DataDir, ConnectorSubdir, source+".json")
}

// readPosition returns the saved position of a file connector (nil: none).
func (s *Server) readPosition(source string) (*connect.FilePosition, error) {
	dir := filepath.Join(s.cfg.DataDir, ConnectorSubdir)
	if err := checkPrivate(dir, true); errors.Is(err, os.ErrNotExist) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	b, err := readState(s.positionPath(source))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var p connect.FilePosition
	if err := strictDecode(b, &p); err != nil {
		return nil, err
	}
	return &p, nil
}

// savePosition replaces the saved position (written aside, then renamed).
func (s *Server) savePosition(source string, p connect.FilePosition) error {
	dir := filepath.Join(s.cfg.DataDir, ConnectorSubdir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	b, err := json.Marshal(p)
	if err != nil {
		return err
	}
	tmp := filepath.Join(dir, "."+source+".tmp")
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.positionPath(source))
}

// StartConnectors binds and starts every connector; they stop with ctx.
// Serve calls it. A connector that cannot start (a port in use) is an
// error: the instance must not run believing it monitors a source it does
// not receive.
func (s *Server) StartConnectors(ctx context.Context) error {
	for i, c := range s.connectors {
		if err := s.buildConnector(c); err != nil {
			for _, d := range s.connectors[:i] {
				if d.closer != nil {
					_ = d.closer.Close()
				}
			}
			return fmt.Errorf("ctl: blue connector %s: %w", c.spec.Source, err)
		}
	}
	for i, c := range s.connectors {
		data := map[string]string{"source": c.spec.Source, "kind": string(c.spec.Kind), "format": string(c.spec.Format)}
		if c.resume != nil {
			// Resumed from there if the file is still the same one.
			data["saved_offset"] = strconv.FormatInt(c.resume.Offset, 10)
		}
		s.op.RLock()
		err := s.journal(ctx, JournalConnectorStarted, "", "", actor, data)
		s.op.RUnlock()
		if err != nil {
			// Fail closed: the connectors already running stop with ctx
			// (the caller cancels it); the others are released here.
			for _, d := range s.connectors[i:] {
				if d.closer != nil {
					_ = d.closer.Close()
				}
			}
			return fmt.Errorf("ctl: blue connector %s: start not journaled: %w", c.spec.Source, err)
		}
		c.mu.Lock()
		c.running = true
		c.mu.Unlock()
		s.connWG.Add(1)
		go s.runConnector(ctx, c)
	}
	return nil
}

func (s *Server) buildConnector(c *connector) error {
	clock := s.clock
	var (
		src    monitor.Source
		stats  func() connect.Stats
		errs   func() uint64
		closer io.Closer
	)
	switch c.spec.Kind {
	case connect.KindSyslog, connect.KindNetFlow:
		lc := connect.ListenerConfig{Source: c.spec.Source, Network: c.spec.Network, Addr: c.spec.Addr,
			Allow: c.spec.Allow, Format: c.spec.Format, Host: c.spec.Host, Clock: clock, Sensors: c.spec.Sensors}
		if c.spec.Network == "tls" {
			tc, err := connect.ServerTLS(c.spec.TLSCert, c.spec.TLSKey, c.spec.TLSClientCA)
			if err != nil {
				return err
			}
			lc.TLS = tc
		}
		l, err := connect.Listen(lc)
		if err != nil {
			return err
		}
		src, stats, closer = l, l.Stats, l
	case connect.KindAgent:
		tc, err := connect.ServerTLS(c.spec.TLSCert, c.spec.TLSKey, c.spec.TLSClientCA)
		if err != nil {
			return err
		}
		l, err := connect.ListenAgents(connect.AgentConfig{Source: c.spec.Source, Addr: c.spec.Addr, Allow: c.spec.Allow,
			TLS: tc, Agents: c.spec.Sensors, Clock: clock, Revoked: c.spec.Revoked})
		if err != nil {
			return err
		}
		src, stats, closer = l, l.Stats, l
	case connect.KindFile:
		f, err := connect.OpenFile(connect.FileConfig{Source: c.spec.Source, Path: c.spec.Path, Format: c.spec.Format, Host: c.spec.Host,
			Clock: clock, Resume: c.resume})
		if err != nil {
			return err
		}
		src, stats, closer = f, f.Stats, f
		c.position = f.Position
	case connect.KindEDR:
		p, err := connect.NewPoll(connect.PollConfig{Source: c.spec.Source, URL: c.spec.URL, Token: c.spec.Token, Interval: c.spec.Interval, Clock: clock,
			StateDir: filepath.Join(s.cfg.DataDir, ConnectorSubdir, "sdk")})
		if err != nil {
			return err
		}
		src, stats, errs = p, p.Stats, p.Errors
		c.mu.Lock()
		c.sdk = p.Health
		c.mu.Unlock()
	case connect.KindAPI:
		a, err := connect.NewAPIFromSpec(c.spec, filepath.Join(s.cfg.DataDir, ConnectorSubdir, "sdk"), clock)
		if err != nil {
			return err
		}
		src, stats, errs = a, a.Stats, a.Errors
		c.mu.Lock()
		c.sdk = a.Health
		c.mu.Unlock()
	case connect.KindProbe:
		pr, err := connect.NewProbe(connect.ProbeConfig{Source: c.spec.Source, URL: c.spec.URL, Host: c.spec.Host, Interval: c.spec.Interval, Scripts: c.spec.Scripts, Clock: clock})
		if err != nil {
			return err
		}
		src, stats = pr, pr.Stats
	case connect.KindSimulated:
		sim, err := connect.NewSimulated(connect.SimConfig{Source: c.spec.Source, Format: c.spec.Format, Host: c.spec.Host, Clock: clock})
		if err != nil {
			return err
		}
		src, stats = sim, sim.Stats
	default:
		return errors.New("unknown connector kind")
	}
	c.mu.Lock() // "blue.status" may read the connector meanwhile
	c.src, c.stats, c.errs, c.closer = src, stats, errs, closer
	c.mu.Unlock()
	return nil
}

// runConnector feeds the collector with the connector's batches, through
// the same path as "blue.ingest", under the operation lock (a ledger
// verification never runs while a batch is being journaled). A batch
// refused because the mandate is inactive or stopped is journaled and
// dropped; a failure of the ledger or the store stops the connector
// (journaled, visible in the status).
func (s *Server) runConnector(ctx context.Context, c *connector) {
	defer s.connWG.Done()
	if c.closer != nil {
		defer func() { _ = c.closer.Close() }()
	}
	actorID := "connector:" + c.spec.Source
	reason := ""
	// An acknowledging source (agents, A1) is told how each batch ended:
	// handled (accepted or refused with a journaled reason), or not, in
	// which case its sender keeps the records and resends them.
	ack := func(error) {}
	if a, ok := c.src.(interface{ Ack(error) }); ok {
		ack = a.Ack
	}
	for {
		batch, err := c.src.Next(ctx)
		if ctx.Err() != nil {
			reason = "instance stopping"
			break
		}
		if errors.Is(err, io.EOF) {
			reason = "end of input"
			break
		}
		if err != nil {
			reason = "source error: " + err.Error()
			break
		}
		s.op.RLock()
		_, ierr := s.blue.Ingest(ctx, c.spec.Source, actorID, batch)
		s.op.RUnlock()
		if ierr == nil || errors.Is(ierr, blue.ErrAlertsPending) || errors.Is(ierr, blue.ErrResponsesPending) {
			ack(nil)
			s.keepPosition(c)
			continue
		}
		// Refused batches are dropped by the other sources (journaled); an
		// agent keeps them and resends once monitoring is accepted again.
		ack(ierr)
		droppable := errors.Is(ierr, monitor.ErrMandateInactive) || errors.Is(ierr, monitor.ErrStopped) || errors.Is(ierr, monitor.ErrBatchTooLarge)
		if droppable && !errors.Is(ierr, monitor.ErrRefusalNotJournaled) {
			s.keepPosition(c) // the refusal is journaled: the batch is handled
			// Each refusal is journaled: wait before the next batch so a
			// sender cannot fill the ledger while monitoring is refused
			// (records arriving meanwhile wait in the bounded queue).
			if !sleepCtx(ctx, refusalBackoff) {
				reason = "instance stopping"
				break
			}
			continue
		}
		reason = "ingest failure: " + ierr.Error()
		break
	}
	c.mu.Lock()
	c.running, c.stopped = false, reason
	c.mu.Unlock()
	jctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	s.op.RLock()
	_ = s.journal(jctx, JournalConnectorStopped, "", "", actor, map[string]string{"source": c.spec.Source, "reason": truncate(reason)})
	s.op.RUnlock()
}

// keepPosition saves where a file connector is, once its batch is handled
// (accepted, or refused and journaled): a restart reads on from there. A
// batch that failed (ledger, store) is not handled: its position is not
// saved, so a restart reads it again.
func (s *Server) keepPosition(c *connector) {
	if c.position == nil {
		return
	}
	if p, ok := c.position(); ok {
		if err := s.savePosition(c.spec.Source, p); err != nil {
			c.posErrs.Add(1)
		}
	}
}

// refusalBackoff is the wait after a refused batch.
const refusalBackoff = time.Second

func sleepCtx(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

func (s *Server) connectorStatus() []ConnectorStatus {
	out := []ConnectorStatus{}
	for _, c := range s.connectors {
		out = append(out, c.status())
	}
	return out
}
