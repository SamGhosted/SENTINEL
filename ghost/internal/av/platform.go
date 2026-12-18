// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package av

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/av/winevent"
	"github.com/SamGhosted/SENTINEL/ghost/internal/av/wininv"
	"github.com/SamGhosted/SENTINEL/ghost/internal/winevt"
)

// queueRecords puts v1 records in the outbox (telemetry: the agent's own
// ledger records its actions and detections, not every forwarded event,
// which ghostd journals when it ingests it). An error means they are not
// all queued: the caller keeps its position and tries again.
func (a *Agent) queueRecords(recs []winevt.Record, severity int) error {
	if a.Outbox == nil {
		return nil
	}
	for _, r := range recs {
		if r.ID == "" {
			continue // no stable identifier: it could not be deduplicated
		}
		raw, err := json.Marshal(r)
		if err != nil {
			return err
		}
		if err := a.Outbox.Add(Record{ID: r.ID, Severity: severity, Line: r.Action + " id=" + r.ID, Event: raw, Queued: a.now().UTC()}); err != nil {
			a.degrade("file d'envoi", err)
			return err
		}
	}
	a.wake()
	return nil
}

// followChannel reads one Windows event log channel for as long as ctx
// lives, restarting after an error with a growing pause.
func (a *Agent) followChannel(ctx context.Context, channel string) {
	r := winevent.Reader{Channel: channel, Dir: a.Cfg.StateDir + "/eventlog"}
	failures := 0
	for ctx.Err() == nil {
		err := r.Follow(ctx, func(evs []winevt.Event) error {
			recs := make([]winevt.Record, 0, len(evs))
			for _, e := range evs {
				if rec, ok := winevt.ToV1(e, a.now()); ok {
					recs = append(recs, rec)
				}
			}
			return a.queueRecords(recs, 5)
		})
		if ctx.Err() != nil {
			return
		}
		failures++
		a.logf("journal Windows %s : %v", channel, err)
		if failures == 1 {
			a.degrade("journal Windows "+channel, err)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(Backoff(failures)):
		}
	}
}

// inventoryLoop takes the inventory at start, then every day.
func (a *Agent) inventoryLoop(ctx context.Context) {
	for {
		inv, err := wininv.Collect()
		if err != nil {
			a.logf("inventaire : %v", err)
		} else if err := a.queueRecords(wininv.Records(inv, a.host(), a.now()), 6); err != nil {
			a.logf("inventaire non mis en file : %v", err)
		} else {
			a.logf("inventaire : %d logiciel(s), %d correctif(s), %d compte(s), %d erreur(s) de lecture", len(inv.Software), len(inv.Hotfixes), len(inv.Accounts), len(inv.Errors))
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(24 * time.Hour):
		}
	}
}

// startNative starts the native collection of the platform (Windows event
// logs and inventory); nothing elsewhere. It returns a description for the
// start message.
func (a *Agent) startNative(ctx context.Context) string {
	if nativeLinux && !a.Cfg.LinuxCollectOff {
		go a.linuxLoop(ctx)
		return "Linux : processus, connexions, modules noyau, tâches planifiées, authentifications"
	}
	if !nativeWindows {
		return ""
	}
	for ch := range winevt.Subscribed {
		go a.followChannel(ctx, ch)
	}
	go a.inventoryLoop(ctx)
	return fmt.Sprintf("journaux Windows (%d canaux) et inventaire", len(winevt.Subscribed))
}
