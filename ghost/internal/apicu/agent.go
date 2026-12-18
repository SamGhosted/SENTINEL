// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package apicu

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Queue is the bounded event queue: when full, events are dropped and
// counted (the drop count is reported), never blocking traffic.
type Queue struct {
	ch      chan Event
	Dropped atomic.Int64
}

// NewQueue holds up to n events.
func NewQueue(n int) *Queue { return &Queue{ch: make(chan Event, n)} }

func (q *Queue) Emit(e Event) {
	select {
	case q.ch <- e:
	default:
		q.Dropped.Add(1)
	}
}

func (q *Queue) drain(max int) []Event {
	var out []Event
	for len(out) < max {
		select {
		case e := <-q.ch:
			out = append(out, e)
		default:
			return out
		}
	}
	return out
}

// Agent links the local chain to the GHOST SaaS.
type Agent struct {
	ID       string
	SaaS     string // https://ghost.example.eu
	Token    string // agent credential (sent as Bearer, never logged)
	Trusted  []ed25519.PublicKey
	StateDir string
	Chain    *Chain
	Bans     *Bans
	Queue    *Queue
	Client   *http.Client
	Log      *log.Logger
	// ApplyFirewall applies the host firewall with rollback (nil: the agent
	// has no CAP_NET_ADMIN and leaves the kernel alone, reporting it).
	ApplyFirewall func(HostFirewall) (*Pending, error)
	// ApplyGateway applies the gateway plan with rollback (gateway mode, E6).
	ApplyGateway func(Gateway) (*Pending, error)
	// ServesTLS says whether the agent has an HTTPS listener, to warn when a
	// policy requires TLS that it cannot offer.
	ServesTLS bool

	mu      sync.Mutex
	version int64
	pending *Pending
	gwPend  *Pending
	stale   bool
}

func (a *Agent) logf(f string, v ...any) {
	if a.Log != nil {
		a.Log.Printf(f, v...)
	}
}

// Version is the policy version in force.
func (a *Agent) Version() int64 { a.mu.Lock(); defer a.mu.Unlock(); return a.version }

// install compiles and swaps a verified policy; raw is cached on disk.
func (a *Agent) install(p Policy, raw []byte) error {
	b, err := Build(p, a.Bans)
	if err != nil {
		return err
	}
	a.Chain.Swap(b.Layers, b.Conf)
	if ps, _ := prefixes(p.Network.Unban); len(ps) > 0 && a.Bans != nil {
		a.logf("policy %d: %d ban(s) lifted (%v)", p.Version, a.Bans.Unban(ps), p.Network.Unban)
	}
	if c, ok := b.Conf[3]; p.TLS.Require && !a.ServesTLS && (!ok || c.Mode == Enforce || c.Mode == "") {
		// Lab correction C21: an agent with no HTTPS listener under a
		// policy that requires TLS answers 426 to every visitor.
		a.logf("ATTENTION : la couche 3 exige HTTPS, mais cet agent n'a aucun port HTTPS : tous les visiteurs reçoivent 426. " +
			"Ajouter un certificat (cert/key ou acme) dans agent.json, ou passer la couche 3 en APPRENDRE dans la console.")
	}
	a.mu.Lock()
	a.version = p.Version
	a.stale = !p.ExpiresAt.IsZero() && time.Now().After(p.ExpiresAt)
	a.mu.Unlock()
	if raw != nil && a.StateDir != "" {
		tmp := filepath.Join(a.StateDir, ".policy.tmp")
		if err := os.WriteFile(tmp, raw, 0o600); err == nil {
			_ = os.Rename(tmp, filepath.Join(a.StateDir, "policy.signed.json"))
		}
	}
	if p.HostFirewall != nil && a.ApplyFirewall != nil {
		pend, err := a.ApplyFirewall(*p.HostFirewall)
		if err != nil {
			a.logf("host firewall not applied: %v", err)
		} else {
			a.mu.Lock()
			a.pending = pend
			a.mu.Unlock()
		}
	}
	if p.Gateway != nil && a.ApplyGateway != nil {
		pend, err := a.ApplyGateway(*p.Gateway)
		if err != nil {
			a.logf("gateway not applied: %v", err)
		} else {
			a.mu.Lock()
			a.gwPend = pend
			a.mu.Unlock()
		}
	}
	a.logf("policy %d in force", p.Version)
	return nil
}

// LoadCached reinstalls the last policy received (verified again: a
// tampered cache is refused). It returns false when there is none.
func (a *Agent) LoadCached() bool {
	raw, err := os.ReadFile(filepath.Join(a.StateDir, "policy.signed.json"))
	if err != nil {
		return false
	}
	p, err := OpenPolicy(raw, a.Trusted, a.ID, -1)
	if err != nil {
		a.logf("cached policy refused: %v", err)
		return false
	}
	return a.install(p, nil) == nil
}

func (a *Agent) do(ctx context.Context, method, path string, body io.Reader, ct string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimRight(a.SaaS, "/")+path, body)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+a.Token)
	if ct != "" {
		req.Header.Set("Content-Type", ct)
	}
	return a.Client.Do(req)
}

// Sync asks the SaaS for a newer policy, then confirms a host firewall
// applied on trial: reaching the SaaS proves the new rules did not cut the
// server off.
func (a *Agent) Sync(ctx context.Context) error {
	resp, err := a.do(ctx, "GET", "/v1/apicu/agents/"+a.ID+"/policy?after="+strconv.FormatInt(a.Version(), 10), nil, "")
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	a.mu.Lock()
	if a.pending != nil {
		if a.pending.Confirm() {
			a.logf("host firewall confirmed")
		}
		a.pending = nil
	}
	if a.gwPend != nil {
		// The SaaS is still reachable through the gateway: keep it.
		if a.gwPend.Confirm() {
			a.logf("gateway confirmed")
		}
		a.gwPend = nil
	}
	a.mu.Unlock()
	switch resp.StatusCode {
	case http.StatusNotModified:
		return nil
	case http.StatusOK:
	default:
		return fmt.Errorf("SaaS answered %d", resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return err
	}
	p, err := OpenPolicy(raw, a.Trusted, a.ID, a.Version())
	if err != nil {
		return err
	}
	return a.install(p, raw)
}

// Ship sends queued events in batches.
func (a *Agent) Ship(ctx context.Context) error {
	evs := a.Queue.drain(5000)
	if len(evs) == 0 && a.Queue.Dropped.Load() == 0 {
		return nil
	}
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	for _, e := range evs {
		_ = enc.Encode(e)
	}
	if d := a.Queue.Dropped.Swap(0); d > 0 {
		_ = enc.Encode(Event{Time: time.Now().UTC(), Layer: "agent", Rule: "AGENT-EVENTS-DROPPED", Reason: strconv.FormatInt(d, 10) + " events dropped (queue full)", Action: "error"})
	}
	resp, err := a.do(ctx, "POST", "/v1/apicu/agents/"+a.ID+"/events?policy="+strconv.FormatInt(a.Version(), 10), &b, "application/x-ndjson")
	if err != nil {
		for _, e := range evs { // put back what fits; the rest is counted
			a.Queue.Emit(e)
		}
		return err
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusAccepted && resp.StatusCode != http.StatusOK {
		return errors.New("events refused: " + resp.Status)
	}
	return nil
}

// Run syncs and ships until ctx ends.
func (a *Agent) Run(ctx context.Context, syncEvery, shipEvery time.Duration) {
	st, sh := time.NewTicker(syncEvery), time.NewTicker(shipEvery)
	defer st.Stop()
	defer sh.Stop()
	if err := a.Sync(ctx); err != nil {
		a.logf("sync: %v (current policy kept)", err)
	}
	for {
		select {
		case <-ctx.Done():
			_ = a.Ship(context.Background())
			return
		case <-st.C:
			if err := a.Sync(ctx); err != nil {
				a.logf("sync: %v (current policy kept)", err)
			}
		case <-sh.C:
			if err := a.Ship(ctx); err != nil {
				a.logf("events: %v", err)
			}
		}
	}
}
