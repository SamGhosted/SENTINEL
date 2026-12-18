// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

// Package enforce is the enforcement bridge GHOST's "api" response executor
// talks to (docs/ghost/BLUE-WAF.md): a small HTTPS service installed on the
// client's side, which speaks GHOST's neutral protocol
//
//	POST   /orders        {"order","action","target","subject","duration_seconds","expires_at"} -> 201 {"ref","expires_at"}
//	DELETE /orders/<ref>  -> 204 (or 404 when already gone)
//	GET    /orders/<ref>  -> 200 {order} while in force, 404 otherwise (read-back, B23)
//
// and applies the orders on a real protection the client already has: the
// IP access rules of Cloudflare, or a deny list read by Nginx or
// ModSecurity/Coraza. It lifts every order at its term by itself, even when
// GHOST is stopped or unreachable (the executor's contract). Audit AUD-04.
//
// Only "address-block" is supported: blocking an address at the edge of a
// website. Every other action is refused (422), never guessed. Addresses
// that must never be blocked (the client's own offices, monitoring,
// payment provider callbacks) are refused by the protected list.
package enforce

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// Backend applies and lifts one address block.
type Backend interface {
	Name() string
	// Block blocks addr; the returned reference identifies the block in
	// the backend (for Unblock).
	Block(ctx context.Context, addr netip.Prefix, note string) (string, error)
	// Unblock lifts a block; a block already gone is not an error.
	Unblock(ctx context.Context, backendRef string) error
}

// Order is one applied block, as kept in the state file.
type Order struct {
	Ref        string    `json:"ref"`
	Order      string    `json:"order"` // GHOST's request id
	Subject    string    `json:"subject"`
	BackendRef string    `json:"backend_ref"`
	ExpiresAt  time.Time `json:"expires_at"`
	// State: "confirmed" when the protection was read back and shows the
	// block (drivers that implement Verifier, and nftables), "sent" when it
	// only accepted it. A block that could not be applied or confirmed is
	// not kept ("failed": refused to GHOST, logged).
	State string `json:"state"`
}

// Order states.
const (
	StateSent      = "sent"
	StateConfirmed = "confirmed"
	StateFailed    = "failed"
)

// Config configures the bridge.
type Config struct {
	Token     string         // bearer token GHOST sends (GHOST_BLUE_ENFORCE_TOKEN_ADDRESS_BLOCK)
	Backend   Backend        // where blocks are applied
	StateFile string         // orders in force (survives a restart, so that terms are honoured)
	Protected []netip.Prefix // never blocked
	Clock     func() time.Time
	// MaxOrders bounds the blocks in force (default 10 000).
	MaxOrders int
	// Log receives one line per applied, lifted or refused order (no secret).
	Log func(format string, a ...any)
}

// Bridge is the HTTP handler and the expiry loop.
type Bridge struct {
	cfg    Config
	mu     sync.Mutex
	orders map[string]Order
}

// MaxDuration is GHOST's longest response (respond.MaxDuration).
const MaxDuration = 24 * time.Hour

// New checks the configuration and loads the orders in force.
func New(cfg Config) (*Bridge, error) {
	if len(cfg.Token) < 32 {
		return nil, errors.New("enforce: the bearer token must be at least 32 characters")
	}
	if cfg.Backend == nil || cfg.StateFile == "" {
		return nil, errors.New("enforce: a backend and a state file are required")
	}
	if cfg.Clock == nil {
		cfg.Clock = time.Now
	}
	if cfg.MaxOrders == 0 {
		cfg.MaxOrders = 10_000
	}
	if cfg.Log == nil {
		cfg.Log = func(string, ...any) {}
	}
	b := &Bridge{cfg: cfg, orders: map[string]Order{}}
	raw, err := os.ReadFile(cfg.StateFile)
	switch {
	case errors.Is(err, os.ErrNotExist):
	case err != nil:
		return nil, err
	default:
		var list []Order
		if err := json.Unmarshal(raw, &list); err != nil {
			return nil, fmt.Errorf("enforce: state file: %w", err)
		}
		for _, o := range list {
			b.orders[o.Ref] = o
		}
	}
	return b, nil
}

// save writes the state atomically (0600). Called with mu held.
func (b *Bridge) save() error {
	list := make([]Order, 0, len(b.orders))
	for _, o := range b.orders {
		list = append(list, o)
	}
	sort.Slice(list, func(i, j int) bool { return list[i].Ref < list[j].Ref })
	raw, _ := json.MarshalIndent(list, "", "  ")
	tmp := b.cfg.StateFile + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, b.cfg.StateFile)
}

type orderIn struct {
	Order           string `json:"order"`
	Action          string `json:"action"`
	Target          string `json:"target"`
	Subject         string `json:"subject"`
	DurationSeconds int    `json:"duration_seconds"`
	ExpiresAt       string `json:"expires_at"`
}

func newRef() string {
	var b [12]byte
	_, _ = rand.Read(b[:])
	return "blk-" + hex.EncodeToString(b[:])
}

// ServeHTTP implements the neutral protocol.
func (b *Bridge) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	got := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	if subtle.ConstantTimeCompare([]byte(got), []byte(b.cfg.Token)) != 1 {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	// The executor's endpoint may carry a base path (https://edge/ghost/v1):
	// only what follows it matters.
	path := r.URL.Path
	if i := strings.Index(path, "/orders"); i >= 0 {
		path = path[i:]
	}
	switch {
	case r.Method == http.MethodPost && path == "/orders":
		b.apply(w, r)
	case r.Method == http.MethodDelete && strings.HasPrefix(path, "/orders/"):
		b.release(w, r, strings.TrimPrefix(path, "/orders/"))
	case r.Method == http.MethodGet && strings.HasPrefix(path, "/orders/"):
		b.mu.Lock()
		o, ok := b.orders[strings.TrimPrefix(path, "/orders/")]
		b.mu.Unlock()
		if !ok {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(o)
	case r.Method == http.MethodGet && path == "/orders":
		b.mu.Lock()
		list := make([]Order, 0, len(b.orders))
		for _, o := range b.orders {
			list = append(list, o)
		}
		b.mu.Unlock()
		sort.Slice(list, func(i, j int) bool { return list[i].ExpiresAt.Before(list[j].ExpiresAt) })
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(list)
	default:
		http.Error(w, "not found", http.StatusNotFound)
	}
}

func (b *Bridge) apply(w http.ResponseWriter, r *http.Request) {
	var in orderIn
	dec := json.NewDecoder(io.LimitReader(r.Body, 16<<10))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil {
		http.Error(w, "malformed order", http.StatusBadRequest)
		return
	}
	if in.Action != "address-block" {
		b.cfg.Log("refused order %q: action %q not supported by this bridge", in.Order, in.Action)
		http.Error(w, "only address-block is supported by this enforcement bridge", http.StatusUnprocessableEntity)
		return
	}
	addr, err := netip.ParseAddr(strings.TrimSpace(in.Subject))
	if err != nil || !addr.IsGlobalUnicast() || addr.IsPrivate() {
		http.Error(w, "the subject must be a public unicast address", http.StatusUnprocessableEntity)
		return
	}
	addr = addr.Unmap()
	for _, p := range b.cfg.Protected {
		if p.Contains(addr) {
			b.cfg.Log("refused order %q: %s is protected", in.Order, addr)
			http.Error(w, "this address is protected and is never blocked", http.StatusUnprocessableEntity)
			return
		}
	}
	if in.DurationSeconds < 60 || time.Duration(in.DurationSeconds)*time.Second > MaxDuration {
		http.Error(w, "duration must be 60 s to 24 h", http.StatusUnprocessableEntity)
		return
	}
	now := b.cfg.Clock().UTC()
	expires := now.Add(time.Duration(in.DurationSeconds) * time.Second)
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, o := range b.orders {
		if o.Subject == addr.String() { // already blocked: extend, do not stack
			if expires.After(o.ExpiresAt) {
				o.ExpiresAt = expires
				b.orders[o.Ref] = o
				_ = b.save()
			}
			writeReceipt(w, o)
			return
		}
	}
	if len(b.orders) >= b.cfg.MaxOrders {
		http.Error(w, "too many blocks in force", http.StatusServiceUnavailable)
		return
	}
	bref, err := b.cfg.Backend.Block(r.Context(), netip.PrefixFrom(addr, addr.BitLen()),
		"GHOST "+in.Order+" until "+expires.Format(time.RFC3339))
	if err != nil {
		b.cfg.Log("order %q: %s %s on %s: %v", in.Order, addr, StateFailed, b.cfg.Backend.Name(), err)
		http.Error(w, "the protection refused or did not confirm the block", http.StatusBadGateway)
		return
	}
	state := StateSent
	if _, ok := b.cfg.Backend.(Verifier); ok || b.cfg.Backend.Name() == "nftables" {
		state = StateConfirmed // read back from the device before Block returned
	}
	o := Order{Ref: newRef(), Order: in.Order, Subject: addr.String(), BackendRef: bref, ExpiresAt: expires, State: state}
	b.orders[o.Ref] = o
	if err := b.save(); err != nil {
		// Fail closed: a block whose term could be forgotten is lifted.
		_ = b.cfg.Backend.Unblock(context.WithoutCancel(r.Context()), bref)
		delete(b.orders, o.Ref)
		http.Error(w, "state not saved", http.StatusInternalServerError)
		return
	}
	b.cfg.Log("blocked %s on %s until %s (order %s, ref %s, %s)", addr, b.cfg.Backend.Name(), expires.Format(time.RFC3339), in.Order, o.Ref, o.State)
	writeReceipt(w, o)
}

func writeReceipt(w http.ResponseWriter, o Order) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(map[string]string{"ref": o.Ref, "expires_at": o.ExpiresAt.Format(time.RFC3339), "state": o.State})
}

func (b *Bridge) release(w http.ResponseWriter, r *http.Request, ref string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	o, ok := b.orders[ref]
	if !ok {
		http.Error(w, "unknown order", http.StatusNotFound)
		return
	}
	if err := b.cfg.Backend.Unblock(r.Context(), o.BackendRef); err != nil {
		http.Error(w, "the protection refused the release", http.StatusBadGateway)
		return
	}
	delete(b.orders, ref)
	_ = b.save()
	b.cfg.Log("lifted %s (ref %s) on request", o.Subject, ref)
	w.WriteHeader(http.StatusNoContent)
}

// Expire lifts every order past its term; it returns how many were lifted.
// A failed lift is retried at the next call.
func (b *Bridge) Expire(ctx context.Context) int {
	now := b.cfg.Clock()
	b.mu.Lock()
	defer b.mu.Unlock()
	n := 0
	for ref, o := range b.orders {
		if now.Before(o.ExpiresAt) {
			continue
		}
		if err := b.cfg.Backend.Unblock(ctx, o.BackendRef); err != nil {
			b.cfg.Log("lifting %s (ref %s) failed, will retry: %v", o.Subject, ref, err)
			continue
		}
		delete(b.orders, ref)
		n++
		b.cfg.Log("lifted %s (ref %s) at its term", o.Subject, ref)
	}
	if n > 0 {
		_ = b.save()
	}
	return n
}

// Run lifts expired orders every interval until ctx ends.
func (b *Bridge) Run(ctx context.Context, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		b.Expire(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// StateDir checks that the state file's directory is private.
func StateDir(path string) error {
	fi, err := os.Stat(filepath.Dir(path))
	if err != nil {
		return err
	}
	if fi.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("%s is readable by others: chmod 0700", filepath.Dir(path))
	}
	return nil
}
