package respond

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"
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
}

// Receipt is what an executor returns once the response is applied.
type Receipt struct {
	Ref       string    `json:"ref"`        // the executor's reference, for release and audit
	ExpiresAt time.Time `json:"expires_at"` // automatic release
}

// Executor applies orders on the client's systems (an EDR agent, a firewall,
// an identity service). A real executor must send its traffic through the
// egress controller it is built with, which only lets the token's
// destinations through, and must honour ctx (cancelled by the kill switch).
type Executor interface {
	Apply(ctx context.Context, o Order) (Receipt, error)
}

// ErrNoExecutor refuses every order: no executor is configured.
var ErrNoExecutor = errors.New("respond: no executor configured, nothing is applied")

// NoExecutor refuses every order (the default: fail closed).
type NoExecutor struct{}

func (NoExecutor) Apply(context.Context, Order) (Receipt, error) { return Receipt{}, ErrNoExecutor }

// SimulatedExecutor records orders and changes nothing. It serves tests and
// laboratory demonstrations; it reaches no system.
type SimulatedExecutor struct {
	mu     sync.Mutex
	clock  interface{ Now() time.Time }
	orders []Order
	fail   error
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

// Orders returns the recorded orders.
func (s *SimulatedExecutor) Orders() []Order {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]Order(nil), s.orders...)
}
