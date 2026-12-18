// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

// Package apicu is GHOST Apicu (docs/ghost/APICU.md): a firewall and web
// application firewall in one, made of EIGHT stacked layers, each a
// different technique, so that bypassing one does not bypass the others
// (defence in depth inside a single request path):
//
//	1 Réseau        addresses, ranges, threat lists, rate per address (+ host firewall, nftables)
//	2 Protocole     HTTP conformance, request smuggling, sizes, methods
//	3 Chiffrement   TLS only, modern parameters, security headers
//	4 WAF           OWASP Core Rule Set on the Coraza engine, plus virtual patches
//	5 API           declared routes, methods, content types, JSON shape, per-route rates
//	6 Robots/abus   scanners, deception paths, credential stuffing, bursts
//	7 Sorties       data leaving: response leak prevention (+ egress firewall, nftables)
//	8 Identité      zero trust: sensitive paths need a signed, short-lived access token
//
// The agent runs at the client, next to the protected service, and obeys a
// policy signed by the GHOST SaaS; it reports every decision back.
//
// Every layer runs in one of three modes: "enforce" (blocks), "learn"
// (records what it would block, lets through: the way to start without
// breaking a site) or "off". A layer that fails (error, panic) follows its
// on_error setting, "block" by default: a broken layer never silently
// opens the door.
package apicu

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/netip"
	"sync"
	"time"
)

// Verdict of a layer.
type Verdict int

const (
	Pass Verdict = iota
	Block
)

// Decision is one layer's answer for one exchange.
type Decision struct {
	Level   int     `json:"level"`
	Layer   string  `json:"layer"`
	Verdict Verdict `json:"-"`
	Rule    string  `json:"rule,omitempty"`
	Reason  string  `json:"reason,omitempty"`
	Status  int     `json:"status,omitempty"` // HTTP status to answer when blocking (default 403)
}

// Ok is the passing decision.
func Ok() Decision { return Decision{Verdict: Pass} }

// Deny builds a blocking decision.
func Deny(rule, reason string) Decision { return Decision{Verdict: Block, Rule: rule, Reason: reason} }

// Exchange is one request (and later its response) as the layers see it.
type Exchange struct {
	ID       string
	Req      *http.Request
	Body     []byte // the request body, read once and bounded (layer 2 refuses larger)
	Client   netip.Addr
	TLS      bool
	Identity string // set by layer 8 when a valid access token is shown
	Start    time.Time

	// Response, filled before the response layers run.
	RespStatus int
	RespHeader http.Header
	RespBody   []byte
}

// Layer inspects requests.
type Layer interface {
	Level() int
	Name() string
	Inspect(x *Exchange) Decision
}

// ResponseLayer also inspects responses (layer 7, and layer 6 for login failures).
type ResponseLayer interface {
	Layer
	InspectResponse(x *Exchange) Decision
}

// Sensor observes every request before any layer decides, so that what a
// higher layer learns (a scanner, a deception path) is not lost when a
// lower layer blocks first. A sensor never blocks the current request; it
// may ban its author for the next ones.
type Sensor interface {
	Observe(x *Exchange)
}

// Escalation bans an address that keeps getting blocked, whatever the
// layers that block it: Threshold blocks within Window → ban for BanFor.
type Escalation struct {
	Threshold int
	Window    time.Duration
	BanFor    time.Duration
	Bans      *Bans
	count     *counter
}

func (e *Escalation) blocked(x *Exchange, now time.Time) {
	if e == nil || e.Bans == nil || e.Threshold <= 0 || !x.Client.IsValid() {
		return
	}
	if e.count == nil {
		e.count = newCounter(200000)
	}
	if e.count.add(x.Client.String(), e.Window, now) >= e.Threshold {
		e.Bans.Ban(x.Client, e.BanFor, "repeated blocks across layers", now)
	}
}

// Mode of a layer.
type Mode string

const (
	Enforce Mode = "enforce"
	Learn   Mode = "learn"
	Off     Mode = "off"
)

// LayerConfig is the per-layer setting.
type LayerConfig struct {
	Mode    Mode   `json:"mode"`
	OnError string `json:"on_error"` // "block" (default) or "pass"
}

// Event is what the agent reports to the SaaS: one per non-passing decision.
type Event struct {
	Time     time.Time `json:"time"`
	ID       string    `json:"id"`
	Client   string    `json:"client"`
	Method   string    `json:"method"`
	Host     string    `json:"host"`
	Path     string    `json:"path"` // without query string (may hold personal data)
	Level    int       `json:"level"`
	Layer    string    `json:"layer"`
	Rule     string    `json:"rule"`
	Reason   string    `json:"reason"`
	Action   string    `json:"action"` // blocked, learned (would have blocked), error
	Identity string    `json:"identity,omitempty"`
}

// Sink receives events. It must not block (the agent drops and counts when full).
type Sink interface{ Emit(Event) }

// Chain runs the layers in order.
type Chain struct {
	mu       sync.RWMutex
	layers   []Layer
	conf     map[int]LayerConfig
	sink     Sink
	Escalate *Escalation
}

// NewChain builds a chain. Layers are sorted by level; conf may be nil
// (every layer enforcing, failing closed).
func NewChain(layers []Layer, conf map[int]LayerConfig, sink Sink) *Chain {
	c := &Chain{sink: sink}
	c.Swap(layers, conf)
	return c
}

// Swap replaces the layers and their settings atomically (policy update).
func (c *Chain) Swap(layers []Layer, conf map[int]LayerConfig) {
	ls := append([]Layer(nil), layers...)
	for i := 1; i < len(ls); i++ { // insertion sort by level: tiny list
		for j := i; j > 0 && ls[j].Level() < ls[j-1].Level(); j-- {
			ls[j], ls[j-1] = ls[j-1], ls[j]
		}
	}
	if conf == nil {
		conf = map[int]LayerConfig{}
	}
	c.mu.Lock()
	c.layers, c.conf = ls, conf
	c.mu.Unlock()
}

func (c *Chain) setting(level int) LayerConfig {
	lc, ok := c.conf[level]
	if !ok || lc.Mode == "" {
		lc.Mode = Enforce
	}
	if lc.OnError == "" {
		lc.OnError = "block"
	}
	return lc
}

func safeRun(f func() Decision) (d Decision, failed bool) {
	defer func() {
		if r := recover(); r != nil {
			d, failed = Deny("layer-failure", fmt.Sprint(r)), true
		}
	}()
	return f(), false
}

func (c *Chain) run(x *Exchange, response bool) (Decision, bool) {
	c.mu.RLock()
	layers := c.layers
	c.mu.RUnlock()
	if !response {
		for _, l := range layers {
			if s, ok := l.(Sensor); ok && c.setting(l.Level()).Mode != Off {
				safeRun(func() Decision { s.Observe(x); return Ok() })
			}
		}
	}
	for _, l := range layers {
		lc := c.setting(l.Level())
		if lc.Mode == Off {
			continue
		}
		var f func() Decision
		if response {
			rl, ok := l.(ResponseLayer)
			if !ok {
				continue
			}
			f = func() Decision { return rl.InspectResponse(x) }
		} else {
			f = func() Decision { return l.Inspect(x) }
		}
		d, failed := safeRun(f)
		d.Level, d.Layer = l.Level(), l.Name()
		if d.Verdict == Pass {
			continue
		}
		action := "blocked"
		switch {
		case failed && lc.OnError == "pass":
			action = "error"
		case lc.Mode == Learn:
			action = "learned"
		}
		c.emit(x, d, action)
		if action == "blocked" {
			// Only what the visitor sent counts towards a ban: a response
			// held back (layer 7) is the server's fault, and plain HTTP
			// (layer 3) is a browser's default, not an attack.
			if !response && d.Level != 3 {
				c.Escalate.blocked(x, time.Now())
			}
			return d, false
		}
	}
	return Decision{}, true
}

// Request runs the request layers: ok is false when the exchange must be refused.
func (c *Chain) Request(x *Exchange) (Decision, bool) { return c.run(x, false) }

// Response runs the response layers.
func (c *Chain) Response(x *Exchange) (Decision, bool) { return c.run(x, true) }

func (c *Chain) emit(x *Exchange, d Decision, action string) {
	if c.sink == nil {
		return
	}
	reason := d.Reason
	if len(reason) > 300 {
		reason = reason[:300]
	}
	c.sink.Emit(Event{Time: time.Now().UTC(), ID: x.ID, Client: x.Client.String(), Method: x.Req.Method, Host: x.Req.Host,
		Path: x.Req.URL.Path, Level: d.Level, Layer: d.Layer, Rule: d.Rule, Reason: reason, Action: action, Identity: x.Identity})
}

// NewID returns a random request identifier (shown on the block page, so a
// visitor can quote it without learning anything about the rules).
func NewID() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

// blockPage is deliberately uninformative: which layer and rule matched is
// in the agent's events, not in the answer an attacker reads.
func blockPage(w http.ResponseWriter, id string, status int) {
	if status < 400 || status > 599 {
		status = http.StatusForbidden
	}
	h := w.Header()
	h.Set("Content-Type", "text/plain; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	fmt.Fprintf(w, "Requête refusée par la politique de sécurité du site.\nRéférence : %s\n", id)
}

type ctxKey struct{}

func withExchange(ctx context.Context, x *Exchange) context.Context {
	return context.WithValue(ctx, ctxKey{}, x)
}

func exchangeOf(ctx context.Context) *Exchange {
	x, _ := ctx.Value(ctxKey{}).(*Exchange)
	return x
}
