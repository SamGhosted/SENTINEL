// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package oob

import (
	"crypto/rand"
	"encoding/base32"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"
)

// tokenRandomBytes is the entropy behind a correlation token (128 bits).
const tokenRandomBytes = 16

// tokenPrefix makes the token a valid DNS label even though the base32
// alphabet can start with a digit, and marks it as a GHOST witness label.
const tokenPrefix = "g"

// Hard caps bound memory against a hostile flood of inbound callbacks.
const (
	defaultMaxTokens       = 4096 // live minted tokens
	defaultMaxInteractions = 8192 // total recorded interactions
	defaultMaxPerToken     = 16   // recorded interactions per token
	maxTokenLabelLen       = 63   // a DNS label is at most 63 bytes
	tokenEncodedLen        = 27   // len(tokenPrefix) + base32(16 bytes, no pad)
)

// Protocol is the channel an interaction arrived on.
type Protocol string

const (
	ProtoDNS   Protocol = "dns"
	ProtoHTTP  Protocol = "http"
	ProtoHTTPS Protocol = "https"
)

// Interaction is the minimal, content-free record that one callback happened.
// It never holds a request or response body: only that a body was present and
// its bounded size (§13).
type Interaction struct {
	Token       string    `json:"token"`
	Protocol    Protocol  `json:"protocol"`
	Source      string    `json:"source"`         // observed source address (sanitized)
	Name        string    `json:"name,omitempty"` // witness name queried (DNS) — sanitized
	Path        string    `json:"path,omitempty"` // request path (HTTP) — sanitized
	At          time.Time `json:"at"`
	BodyPresent bool      `json:"body_present,omitempty"`
	BodyBytes   int       `json:"body_bytes,omitempty"`
	InWindow    bool      `json:"in_window"` // minted token, within its mandate window
}

type binding struct {
	mandateID string
	requestID string
	mintedAt  time.Time
	expiresAt time.Time
}

// Registry mints correlation tokens and records the interactions they draw. It
// is safe for concurrent use: receivers record from many goroutines while the
// decision point mints and the orchestrator queries.
type Registry struct {
	now func() time.Time

	maxTokens, maxInteractions, maxPerToken int

	seal Sealer // optional durable, tamper-evident sink (fail closed)

	mu           sync.Mutex
	bindings     map[string]binding       // token -> who/when
	interactions map[string][]Interaction // token -> recorded callbacks
	total        int                      // total recorded interactions
	droppedUnk   uint64                   // callbacks to unknown/expired tokens
	droppedFull  uint64                   // callbacks dropped because a cap was hit
	droppedSeal  uint64                   // callbacks dropped because sealing failed
}

// Sealer records an interaction durably and tamper-evidently (e.g. an
// internal/audit ledger) before it is served. A Record that cannot seal does
// not store the interaction and the receiver stays silent (fail closed).
type Sealer interface {
	Seal(in Interaction) error
}

// SetSealer attaches a durable sink. Call it before serving.
func (r *Registry) SetSealer(s Sealer) { r.seal = s }

// NewRegistry builds a registry. now may be nil (defaults to time.Now UTC).
func NewRegistry(now func() time.Time) *Registry {
	if now == nil {
		now = func() time.Time { return time.Now().UTC() }
	}
	return &Registry{
		now:             now,
		maxTokens:       defaultMaxTokens,
		maxInteractions: defaultMaxInteractions,
		maxPerToken:     defaultMaxPerToken,
		bindings:        map[string]binding{},
		interactions:    map[string][]Interaction{},
	}
}

// Mint issues a fresh, unguessable correlation token bound to one mandate and
// request, valid for ttl. The token is a DNS-label-safe, URL-safe lowercase
// string. It fails closed when the live-token cap is reached.
func (r *Registry) Mint(mandateID, requestID string, ttl time.Duration) (string, error) {
	if strings.TrimSpace(mandateID) == "" || strings.TrimSpace(requestID) == "" {
		return "", errors.New("oob: mandate and request are required to mint a token")
	}
	if ttl <= 0 {
		return "", errors.New("oob: token ttl must be positive")
	}
	tok, err := newTokenID()
	if err != nil {
		return "", err
	}
	now := r.now()
	r.mu.Lock()
	defer r.mu.Unlock()
	r.evictExpiredLocked(now)
	if len(r.bindings) >= r.maxTokens {
		return "", fmt.Errorf("oob: live-token cap %d reached; narrow the campaign", r.maxTokens)
	}
	if _, clash := r.bindings[tok]; clash { // astronomically unlikely
		return "", errors.New("oob: token collision")
	}
	r.bindings[tok] = binding{mandateID: mandateID, requestID: requestID, mintedAt: now, expiresAt: now.Add(ttl)}
	return tok, nil
}

// newTokenID returns a lowercase base32 token with a letter prefix.
func newTokenID() (string, error) {
	b := make([]byte, tokenRandomBytes)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("oob: entropy: %w", err)
	}
	enc := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(b)
	return tokenPrefix + strings.ToLower(enc), nil
}

// looksLikeToken is a cheap shape check before a map lookup, so random inbound
// labels never reach the binding map as keys of unbounded shape.
func looksLikeToken(s string) bool {
	if len(s) != tokenEncodedLen || !strings.HasPrefix(s, tokenPrefix) {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		// base32 lowercased: a-z and 2-7.
		if !((c >= 'a' && c <= 'z') || (c >= '2' && c <= '7')) {
			return false
		}
	}
	return true
}

// Record stores one interaction. It returns true when the interaction was
// recorded (a minted, unexpired token within caps). It returns false for an
// unknown or expired token, or when a cap is hit: the receiver must then answer
// nothing (fail closed). Record never stores a body — the caller passes only
// the presence flag and bounded size.
func (r *Registry) Record(in Interaction) bool {
	if !looksLikeToken(in.Token) {
		r.mu.Lock()
		r.droppedUnk++
		r.mu.Unlock()
		return false
	}
	in.Source = clipField(in.Source)
	in.Name = clipField(in.Name)
	in.Path = clipField(in.Path)
	now := r.now()
	if in.At.IsZero() {
		in.At = now
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	b, ok := r.bindings[in.Token]
	if !ok {
		r.droppedUnk++
		return false
	}
	in.InWindow = !in.At.Before(b.mintedAt) && !in.At.After(b.expiresAt)
	if !in.InWindow {
		// A late or out-of-window callback is not a finding; count it, do not
		// grow the store, and tell the receiver to stay silent.
		r.droppedUnk++
		return false
	}
	if r.total >= r.maxInteractions || len(r.interactions[in.Token]) >= r.maxPerToken {
		r.droppedFull++
		return false
	}
	// Seal durably BEFORE storing and serving: if the proof cannot be made
	// tamper-evident, it is not retained and the receiver stays silent.
	if r.seal != nil {
		if err := r.seal.Seal(in); err != nil {
			r.droppedSeal++
			return false
		}
	}
	r.interactions[in.Token] = append(r.interactions[in.Token], in)
	r.total++
	return true
}

// InteractionsFor returns the recorded in-window interactions for a request, in
// arrival order. A technique's finding is confirmed only if this is non-empty.
func (r *Registry) InteractionsFor(requestID string) []Interaction {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []Interaction
	for tok, b := range r.bindings {
		if b.requestID != requestID {
			continue
		}
		out = append(out, r.interactions[tok]...)
	}
	return out
}

// InteractionsForToken returns the recorded in-window interactions for one
// correlation token, in arrival order. It is the direct lookup a caller uses
// when it holds the token it minted (e.g. the witness host of a probe).
func (r *Registry) InteractionsForToken(token string) []Interaction {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]Interaction, len(r.interactions[token]))
	copy(out, r.interactions[token])
	return out
}

// Confirmed reports whether at least one in-window interaction was recorded for
// the token: the binary L3 signal "interaction observed".
func (r *Registry) Confirmed(token string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.interactions[token]) > 0
}

// Stats reports bounded counters for operability (no per-interaction detail).
func (r *Registry) Stats() (liveTokens, recorded int, droppedUnknown, droppedFull, droppedSeal uint64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.bindings), r.total, r.droppedUnk, r.droppedFull, r.droppedSeal
}

// evictExpiredLocked drops tokens past their window and the interactions under
// them, keeping memory bounded over a long campaign. Caller holds the lock.
func (r *Registry) evictExpiredLocked(now time.Time) {
	for tok, b := range r.bindings {
		if now.After(b.expiresAt) {
			r.total -= len(r.interactions[tok])
			delete(r.interactions, tok)
			delete(r.bindings, tok)
		}
	}
	if r.total < 0 {
		r.total = 0
	}
}

// clipField sanitizes a value observed from the network before it is stored:
// control characters dropped, valid UTF-8, bounded length.
func clipField(s string) string {
	const max = 255
	s = strings.Map(func(ru rune) rune {
		if ru == '\t' || ru == '\r' || ru == '\n' {
			return ' '
		}
		if ru < 0x20 || ru == 0x7f {
			return -1
		}
		return ru
	}, s)
	s = strings.ToValidUTF8(s, "")
	s = strings.TrimSpace(s)
	if len(s) > max {
		return s[:max]
	}
	return s
}
