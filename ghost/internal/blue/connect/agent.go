// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package connect

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/SamGhosted/SENTINEL/ghost/internal/pqtls"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"regexp"
	"sync"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/monitor"
)

// Agent connector (A1): GHOST agents deliver their events over HTTPS with
// mutual TLS and get an acknowledgement once the collector has handled the
// batch (journaled, stored, or refused with a journaled reason for each
// record). Syslog has no acknowledgement: an agent that only knows the
// transport accepted its bytes can lose them silently in the queue of a
// listener. Here an agent removes an event from its durable queue only
// when GHOST has answered for it.
//
// Every record carries the agent's stable identifier ("id"): the collector
// refuses a second copy as a duplicate (monitor.ReasonDuplicate), so an
// agent that resends after a lost answer never creates a second event.
//
// The agent is known by its client certificate (identity: first DNS name,
// else common name), which must chain to the agents' CA and be a declared
// agent; its address must be allowed (defence in depth). Each event is
// bound to the agent that delivered it (attribute "sensor"), whatever host
// it claims to be about.

const (
	// AgentPath is where agents post their batches.
	AgentPath = "/v1/agent/events"
	// agentAckTimeout bounds the wait for the collector's answer; the agent
	// resends after it (the identifiers make that harmless).
	agentAckTimeout = 30 * time.Second
	agentMaxBody    = MaxBatchBytes
	agentQueue      = 64 // batches waiting for the collector
)

var eventIDRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{7,127}$`)

// AgentConfig configures the agent connector.
type AgentConfig struct {
	Source string
	Addr   string
	Allow  []netip.Prefix
	TLS    *tls.Config // ServerTLS: server certificate and the agents' CA
	Agents []string    // declared agent identities
	Clock  monitor.Clock
	// Revoked is the console's revocation list (agent -> time): a
	// certificate of a revoked agent issued before that time is refused
	// (B6). Read again when it changes; unreadable means every agent is
	// refused (fail closed).
	Revoked string
}

// AgentAck is the answer to a batch.
type AgentAck struct {
	Accepted []string `json:"accepted"` // identifiers handled by the collector
}

type agentBatch struct {
	records [][]byte
	ids     []string
	done    chan error // buffered: the collector never waits for the handler
}

// AgentListener receives agents' batches. It is a monitor.Source whose
// batches are acknowledged with Ack.
type AgentListener struct {
	cfg      AgentConfig
	agents   map[string]bool
	anyAgent bool
	rev      *revocations
	ch       chan *agentBatch
	srv      *http.Server
	ln       net.Listener
	c        counters
	mu       sync.Mutex
	current  *agentBatch
	closed   chan struct{}
	once     sync.Once
}

// ListenAgents starts the agent connector.
func ListenAgents(cfg AgentConfig) (*AgentListener, error) {
	if len(cfg.Allow) == 0 {
		return nil, errors.New("connect: the agent connector needs the addresses of the allowed agents")
	}
	if cfg.Clock == nil {
		return nil, errors.New("connect: a clock is required")
	}
	if cfg.TLS == nil || cfg.TLS.ClientAuth != tls.RequireAndVerifyClientCert || len(cfg.Agents) == 0 {
		return nil, errors.New("connect: the agent connector needs a server certificate, the agents' CA and the declared agents")
	}
	l := &AgentListener{cfg: cfg, agents: map[string]bool{}, rev: &revocations{path: cfg.Revoked}, ch: make(chan *agentBatch, agentQueue), closed: make(chan struct{})}
	for _, a := range cfg.Agents {
		if a == "*" {
			// Any agent whose certificate the agents' authority issued
			// (console enrollment, A9): that authority must issue for
			// GHOST agents only. Each event still carries the identity.
			l.anyAgent = true
			continue
		}
		if !sensorRE.MatchString(a) {
			return nil, fmt.Errorf("connect: invalid agent identity %q", a)
		}
		l.agents[a] = true
	}
	tc := pqtls.Strict(cfg.TLS) // GHOST agents: post-quantum hybrid only
	ln, err := net.Listen("tcp", cfg.Addr)
	if err != nil {
		return nil, err
	}
	l.ln = tls.NewListener(ln, tc)
	mux := http.NewServeMux()
	mux.HandleFunc("POST "+AgentPath, l.handle)
	l.srv = &http.Server{Handler: mux, ReadHeaderTimeout: tlsHandshakeTimeout, ReadTimeout: time.Minute,
		WriteTimeout: agentAckTimeout + 30*time.Second, IdleTimeout: idleTimeout, MaxHeaderBytes: 16 << 10,
		ErrorLog: nil}
	go func() { _ = l.srv.Serve(l.ln) }()
	return l, nil
}

// Addr is the listening address (tests).
func (l *AgentListener) Addr() net.Addr { return l.ln.Addr() }

func (l *AgentListener) handle(w http.ResponseWriter, r *http.Request) {
	if !l.allowed(r.RemoteAddr) {
		l.c.refusedSender.Add(1)
		http.Error(w, "sender not allowed", http.StatusForbidden)
		return
	}
	agent, ok := "", false
	if r.TLS != nil {
		agent, ok = sensorOf(*r.TLS)
	}
	if !ok || !(l.agents[agent] || l.anyAgent) {
		l.c.refusedSender.Add(1)
		http.Error(w, "agent not declared", http.StatusForbidden)
		return
	}
	if l.revoked(agent, r.TLS.PeerCertificates[0].NotBefore) {
		l.c.refusedSender.Add(1)
		http.Error(w, "agent revoked", http.StatusForbidden)
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, agentMaxBody+1))
	if err != nil || len(body) > agentMaxBody {
		l.c.tooLong.Add(1)
		http.Error(w, "batch too large", http.StatusRequestEntityTooLarge)
		return
	}
	var in struct {
		Records []map[string]any `json:"records"`
	}
	if err := json.Unmarshal(body, &in); err != nil || len(in.Records) == 0 || len(in.Records) > MaxBatch {
		http.Error(w, "a batch is {\"records\": [...]} with 1 to 1000 records", http.StatusBadRequest)
		return
	}
	b := &agentBatch{done: make(chan error, 1)}
	for _, rec := range in.Records {
		id, _ := rec["id"].(string)
		if !eventIDRE.MatchString(id) {
			http.Error(w, "every record needs a stable identifier (id, 8 to 128 characters)", http.StatusBadRequest)
			return
		}
		// The event is bound to the agent that delivered it.
		attrs, _ := rec["attrs"].(map[string]any)
		if attrs == nil {
			attrs = map[string]any{}
		}
		attrs["sensor"] = agent
		rec["attrs"] = attrs
		raw, err := json.Marshal(rec)
		if err != nil {
			http.Error(w, "unreadable record", http.StatusBadRequest)
			return
		}
		b.records = append(b.records, raw)
		b.ids = append(b.ids, id)
	}
	l.c.received.Add(uint64(len(b.records)))
	select {
	case l.ch <- b:
	default:
		l.c.droppedFull.Add(uint64(len(b.records)))
		w.Header().Set("Retry-After", "5")
		http.Error(w, "collector busy", http.StatusServiceUnavailable)
		return
	}
	t := time.NewTimer(agentAckTimeout)
	defer t.Stop()
	select {
	case err := <-b.done:
		if err != nil {
			w.Header().Set("Retry-After", "30")
			http.Error(w, "not handled: "+err.Error(), http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(AgentAck{Accepted: b.ids})
	case <-t.C:
		// The batch may still be handled: the agent resends and the
		// identifiers turn the second copy into journaled duplicates.
		http.Error(w, "no answer from the collector in time", http.StatusGatewayTimeout)
	case <-r.Context().Done():
	case <-l.closed:
		http.Error(w, "instance stopping", http.StatusServiceUnavailable)
	}
}

func (l *AgentListener) allowed(remote string) bool {
	ap, err := netip.ParseAddrPort(remote)
	if err != nil {
		return false
	}
	ip := ap.Addr().Unmap()
	for _, p := range l.cfg.Allow {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

// Next implements monitor.Source: the next agent batch. The previous one
// must have been acknowledged (Ack).
func (l *AgentListener) Next(ctx context.Context) ([][]byte, error) {
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-l.closed:
		return nil, io.EOF
	case b := <-l.ch:
		l.mu.Lock()
		l.current = b
		l.mu.Unlock()
		return b.records, nil
	}
}

// Ack answers the agent for the batch returned by the last Next: nil once
// the collector has handled it, else the reason it was not (the agent keeps
// the records and resends them).
func (l *AgentListener) Ack(err error) {
	l.mu.Lock()
	b := l.current
	l.current = nil
	l.mu.Unlock()
	if b != nil {
		b.done <- err
	}
}

// Stats implements the connector counters.
func (l *AgentListener) Stats() Stats { return l.c.snapshot() }

// Close stops the listener; agents waiting for an answer are told to retry.
func (l *AgentListener) Close() error {
	var err error
	l.once.Do(func() {
		close(l.closed)
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		err = l.srv.Shutdown(ctx)
	})
	return err
}

// ID implements monitor.Source.
func (l *AgentListener) ID() string { return l.cfg.Source }

var _ monitor.Source = (*AgentListener)(nil)

type revocations struct {
	mu    sync.Mutex
	path  string
	mod   time.Time
	size  int64
	list  map[string]time.Time
	error bool
}

// revoked reports whether the agent's certificate (issued at notBefore)
// is revoked; an unreadable list refuses everyone.
func (l *AgentListener) revoked(agent string, notBefore time.Time) bool {
	r := l.rev
	if r == nil || r.path == "" {
		return false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	st, err := os.Stat(r.path)
	switch {
	case errors.Is(err, os.ErrNotExist):
		r.list, r.error = nil, false // no revocation yet
	case err != nil:
		r.error = true
	case !st.ModTime().Equal(r.mod) || st.Size() != r.size:
		b, err := os.ReadFile(r.path)
		m := map[string]time.Time{}
		if err == nil {
			err = json.Unmarshal(b, &m)
		}
		if err != nil {
			r.error = true
		} else {
			r.list, r.error, r.mod, r.size = m, false, st.ModTime(), st.Size()
		}
	}
	if r.error {
		return true
	}
	at, ok := r.list[agent]
	return ok && notBefore.Before(at)
}
