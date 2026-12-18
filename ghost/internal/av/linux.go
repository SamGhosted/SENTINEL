// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package av

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/linuxagent"
)

// linuxLoop runs the enriched Linux collection (B5) every 30 seconds and
// queues its records in the durable outbox (A1).
func (a *Agent) linuxLoop(ctx context.Context) {
	c := linuxagent.Config{Root: "/", Host: a.host()}
	if a.Cfg.PseudonymizeUsers {
		k, err := pseudonymKey(filepath.Join(a.Cfg.StateDir, "pseudonym.key"))
		if err != nil {
			a.logf("pseudonymisation impossible, collecte Linux arrêtée : %v", err)
			return // fail closed: never send names the operator asked to hide
		}
		c.PseudonymKey = k
	}
	offsets := map[string]int64{}
	var prev linuxagent.Snapshot
	for {
		cur, err := c.Collect()
		if err != nil {
			a.logf("collecte Linux : %v", err)
		} else {
			recs := c.Diff(prev, cur, a.now())
			for _, l := range linuxagent.AuthLogs {
				st, err := os.Stat(filepath.Join("/", l))
				if err != nil {
					continue
				}
				off, seen := offsets[l]
				if !seen {
					off = st.Size() // start at the end: history is not replayed
				}
				r, next, err := c.Auth(l, off, a.now())
				if err == nil {
					recs = append(recs, r...)
					offsets[l] = next
				}
			}
			if err := a.queueLinux(recs); err != nil {
				a.logf("collecte Linux non mise en file : %v", err)
			} else {
				prev = cur
				a.mu.Lock()
				a.health.LastCollect = a.now().UTC()
				a.mu.Unlock()
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(30 * time.Second):
		}
	}
}

func (a *Agent) queueLinux(recs []linuxagent.Record) error {
	if a.Outbox == nil {
		return nil
	}
	for _, r := range recs {
		raw, err := json.Marshal(r)
		if err != nil {
			return err
		}
		if err := a.Outbox.Add(Record{ID: r.ID, Severity: 6, Line: r.Action + " id=" + r.ID, Event: raw, Queued: a.now().UTC()}); err != nil {
			a.degrade("file d'envoi", err)
			return err
		}
	}
	if len(recs) > 0 {
		a.wake()
	}
	return nil
}

// pseudonymKey loads or creates the agent's pseudonymization key (32
// random bytes, readable by the agent only).
func pseudonymKey(p string) ([]byte, error) {
	b, err := os.ReadFile(p) // #nosec G304 -- in the agent's state directory
	if err == nil {
		if len(b) != 32 {
			return nil, errors.New("pseudonym key damaged")
		}
		return b, nil
	}
	if !os.IsNotExist(err) {
		return nil, err
	}
	k := make([]byte, 32)
	if _, err := rand.Read(k); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) // #nosec G304 -- in the agent's state directory
	if err != nil {
		return nil, err
	}
	if _, err := f.Write(k); err != nil {
		_ = f.Close()
		return nil, err
	}
	return k, f.Close()
}
