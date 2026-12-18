// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package ctl

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/monitor"
	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/notify"
	"github.com/SamGhosted/SENTINEL/ghost/internal/policy"
)

// Operations of the on-call duty (E9).
const (
	OpBlueOnCall    = "blue.oncall"     // the rota, who is on call, the open pages
	OpBlueAck       = "blue.ack"        // acknowledge an alert (stops the escalation)
	OpBlueOnCallSet = "blue.oncall.set" // replace the rota (instance administrators)
)

// Files of the on-call duty in the data directory.
const (
	onCallStateFile = "blue-oncall.json"      // pages, across restarts
	onCallRotaFile  = "blue-oncall-rota.json" // rota set from the console (overrides world.json)
)

// BlueAckRequest names the alert acknowledged.
type BlueAckRequest struct {
	Alert string `json:"alert"`
}

// buildEscalator builds the on-call escalation when a rota is declared
// (world.json blue.oncall, or the rota set from the console).
func (s *Server) buildEscalator(cfg *WorldBlue, chans map[string]notify.Channel, journal monitor.JournalFunc, loc *time.Location, consoleURL string) error {
	s.oncall = nil
	rota := cfg.OnCall
	if raw, err := os.ReadFile(filepath.Join(s.cfg.DataDir, onCallRotaFile)); err == nil { // #nosec G304 -- the instance's data directory
		var r notify.Rota
		if err := json.Unmarshal(raw, &r); err != nil {
			return errors.New("ctl: blue on-call: the rota set from the console is damaged")
		}
		rota = &r
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if rota == nil {
		return nil
	}
	e, err := notify.NewEscalator(notify.EscalatorConfig{Rota: *rota, Channels: chans, Journal: journal,
		Clock: func() time.Time { return s.clock.Now() }, Location: loc, ConsoleURL: consoleURL,
		StatePath: filepath.Join(s.cfg.DataDir, onCallStateFile)})
	if err != nil {
		return err
	}
	s.oncall = e
	return nil
}

func (s *Server) blueOnCall(ctx context.Context, op, who string, decode func(any) error) (any, error) {
	if _, err := s.requireBlue(ctx, who); err != nil {
		return nil, err
	}
	if s.oncall == nil {
		return nil, errors.New("no on-call rota (world.json blue.oncall)")
	}
	n, ok := policy.NormalizeSubject(who)
	admin := ok && s.blueAdmins[n]
	switch op {
	case OpBlueOnCall:
		return s.oncall.View(admin), nil
	case OpBlueAck:
		var r BlueAckRequest
		if err := decode(&r); err != nil {
			return nil, err
		}
		if who == "" {
			return nil, errors.New("blue.ack needs the identity of who takes the alert (-as)")
		}
		return s.oncall.Ack(ctx, r.Alert, who, s.blueJournal)
	case OpBlueOnCallSet:
		if !admin {
			return nil, errors.New("blue.oncall.set is reserved to the instance administrators")
		}
		var r notify.Rota
		if err := decode(&r); err != nil {
			return nil, err
		}
		if err := notify.CheckRota(r); err != nil {
			return nil, err
		}
		if err := s.journal(ctx, "blue.oncall.set", "", "", who, map[string]string{"people": itoa(len(r.People)), "shifts": itoa(len(r.Shifts))}); err != nil {
			return nil, errors.Join(errors.New("change not journaled, nothing changed"), err)
		}
		if err := s.oncall.SetRota(r); err != nil {
			return nil, err
		}
		b, _ := json.Marshal(r)
		if err := writeFileAtomic(filepath.Join(s.cfg.DataDir, onCallRotaFile), b, 0o600); err != nil {
			return nil, err
		}
		return s.oncall.View(true), nil
	}
	return nil, errors.New("unknown on-call operation")
}

func itoa(n int) string { return strconv.Itoa(n) }
