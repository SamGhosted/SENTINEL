// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package respond

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
)

// Order is an authorized response, ready to be applied on the client's
// system Target. Subject is what the action is about (an address, an
// account, the host itself).
type Order struct {
	RequestID string        `json:"request"`
	Action    Action        `json:"action"`
	Target    string        `json:"target"`
	Subject   string        `json:"subject"`
	Duration  time.Duration `json:"duration_ns"`
	// Release, for a release order (palier D5), is the executor's
	// reference of the applied response to lift; Action is then the
	// action being lifted.
	Release string `json:"release,omitempty"`
	// Token is the execution token of the request: a real executor opens
	// its egress session with it (never journaled nor serialized).
	Token model.ExecutionToken `json:"-"`
}

// Receipt is what an executor returns once the response is applied.
type Receipt struct {
	Ref       string    `json:"ref"`        // the executor's reference, for release and audit
	ExpiresAt time.Time `json:"expires_at"` // automatic release
	// State is how far the application is established (B23): confirmed
	// by reading the target back, or only sent.
	State string `json:"state,omitempty"`
}

// Executor applies orders on the client's systems (an EDR agent, a firewall,
// an identity service). A real executor must send its traffic through the
// egress controller it is built with, which only lets the token's
// destinations through, and must honour ctx (cancelled by the kill switch).
//
// Release lifts a response applied earlier (o.Release is its reference);
// lifting a response already gone is not an error.
type Executor interface {
	Apply(ctx context.Context, o Order) (Receipt, error)
	Release(ctx context.Context, o Order) error
}

// ErrNoExecutor refuses every order: no executor is configured.
var ErrNoExecutor = errors.New("respond: no executor configured, nothing is applied")

// NoExecutor refuses every order (the default: fail closed).
type NoExecutor struct{}

func (NoExecutor) Apply(context.Context, Order) (Receipt, error) { return Receipt{}, ErrNoExecutor }

// Release refuses.
func (NoExecutor) Release(context.Context, Order) error { return ErrNoExecutor }

// SimulatedExecutor records orders and changes nothing. It serves tests and
// laboratory demonstrations; it reaches no system.
type SimulatedExecutor struct {
	mu     sync.Mutex
	clock  interface{ Now() time.Time }
	orders []Order
	fail   error
	lie    bool
	n      int
}

// NewSimulatedExecutor returns an executor that records.
func NewSimulatedExecutor(clock interface{ Now() time.Time }) *SimulatedExecutor {
	return &SimulatedExecutor{clock: clock}
}

// Fail makes the next orders fail with err (nil restores success).
func (s *SimulatedExecutor) Fail(err error) { s.mu.Lock(); s.fail = err; s.mu.Unlock() }

// Apply records o.
func (s *SimulatedExecutor) Apply(ctx context.Context, o Order) (Receipt, error) {
	if err := ctx.Err(); err != nil {
		return Receipt{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.fail != nil {
		return Receipt{}, s.fail
	}
	s.orders = append(s.orders, o)
	s.n++
	return Receipt{Ref: fmt.Sprintf("sim-%d", s.n), ExpiresAt: s.clock.Now().UTC().Add(o.Duration)}, nil
}

// Release records a release order (o.Release names the reference).
func (s *SimulatedExecutor) Release(ctx context.Context, o Order) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.fail != nil {
		return s.fail
	}
	s.orders = append(s.orders, o)
	return nil
}

// Orders returns the recorded orders.
func (s *SimulatedExecutor) Orders() []Order {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]Order(nil), s.orders...)
}

// Confirmation states of an applied response (B23).
const (
	ConfirmConfirmed  = "confirmed"   // the target shows the response in force
	ConfirmSent       = "sent"        // the target accepted it but cannot be read back
	ConfirmNotApplied = "not_applied" // read back: the target does not show it
)

// Verifier is implemented by an executor that can read the target back:
// Verify reports whether the response of receipt rc is in force there.
// ErrCannotVerify means the target offers no read-back (state "sent").
type Verifier interface {
	Verify(ctx context.Context, o Order, rc Receipt) (bool, error)
}

// ErrCannotVerify: the target accepts orders but cannot be read back.
var ErrCannotVerify = errors.New("respond: the target cannot be read back")

// Verify implements Verifier: a recorded order is in force unless Lie is set.
func (s *SimulatedExecutor) Verify(ctx context.Context, o Order, rc Receipt) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return !s.lie, nil
}

// Lie makes the simulated target acknowledge orders without applying them
// (the read-back then shows nothing): for tests of the confirmation.
func (s *SimulatedExecutor) Lie(v bool) { s.mu.Lock(); s.lie = v; s.mu.Unlock() }
