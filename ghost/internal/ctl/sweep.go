// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package ctl

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"github.com/SamGhosted/SENTINEL/ghost/internal/addrslice"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
	"github.com/SamGhosted/SENTINEL/ghost/internal/policy"
)

// A complete sweep (C11) covers a large port list (up to 1-65535) at L2 by
// cutting it into batches that each fit the limits of one execution: the
// engines' connection budget, the token's rate and its lifetime. Every batch
// is an ordinary request taken through submit: module gate, decision point,
// token, journal before execution, kill switch. Nothing is authorized once
// for all: what the batches share is the operator's declaration (mandate,
// targets, technique, campaign, rate), recorded in the ledger when the sweep
// starts, and the sweep identifier carried in each batch's parameters (hence
// in its digest).

const (
	OpSweepStart  = "red.sweep.start"
	OpSweepStatus = "red.sweep.status"
	OpSweepStop   = "red.sweep.stop"

	// SweepMaxConnections is the connection budget of one batch: the
	// default of the L2 engines (discovery, fingerprint).
	SweepMaxConnections = 512
	// sweepTimeShare is the share of a token's lifetime a batch may plan
	// to use at the declared rate; the rest is margin (engine deadline,
	// slow answers).
	sweepTimeShare = 0.6
	// maxSweeps bounds the sweeps kept (running or finished).
	maxSweeps = 32
	// ParamSweep and ParamSweepBatch tie a batch to its sweep.
	ParamSweep      = "sweep"
	ParamSweepBatch = "sweep_batch"
)

// SweepRequest starts a sweep: the request of one batch (its "ports"
// parameter is replaced by each batch's ports) and the ports to cover.
type SweepRequest struct {
	Request RequestJSON `json:"request"`
	Ports   string      `json:"ports"`
}

// SweepID names a sweep (status, stop).
type SweepID struct {
	ID string `json:"id,omitempty"`
}

// SweepBatchJSON is the outcome of one batch.
type SweepBatchJSON struct {
	Ports     string `json:"ports"`
	RequestID string `json:"request_id,omitempty"`
	Status    string `json:"status"`
	Summary   string `json:"summary,omitempty"`
	Error     string `json:"error,omitempty"`
}

// SweepJSON describes a sweep.
type SweepJSON struct {
	ID        string           `json:"id"`
	By        string           `json:"by"`
	Mandate   string           `json:"mandate"`
	Engine    string           `json:"engine"`
	Technique string           `json:"technique"`
	Targets   []string         `json:"targets"`
	Ports     string           `json:"ports"`
	PortCount int              `json:"port_count"`
	BatchSize int              `json:"batch_size"`
	Batches   int              `json:"batches"`
	Done      int              `json:"done"`
	State     string           `json:"state"` // running, finished, stopped, failed
	Error     string           `json:"error,omitempty"`
	Started   time.Time        `json:"started"`
	Ended     *time.Time       `json:"ended,omitempty"`
	Results   []SweepBatchJSON `json:"results"`
}

// sweepBook holds the sweeps of the server and the context their runs
// share, cancelled by Close.
type sweepBook struct {
	mu     sync.Mutex
	list   []*sweepRun
	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup
}

type sweepRun struct {
	view    SweepJSON
	batches []string
	groups  []SweepGroup // targets and address slice of each batch (same index)
	req     RequestJSON
	stop    context.CancelFunc
}

// ExpandPorts reads a "ports" value ("22,80,8000-8100") into a sorted list
// without duplicates.
func ExpandPorts(spec string) ([]int, error) {
	set := map[int]bool{}
	for _, f := range strings.Split(spec, ",") {
		lo, hi, err := policy.ParsePortRange(f)
		if err != nil {
			return nil, err
		}
		for n := lo; n <= hi; n++ {
			set[n] = true
		}
	}
	out := make([]int, 0, len(set))
	for n := range set {
		out = append(out, n)
	}
	sort.Ints(out)
	return out, nil
}

// CompactPorts writes a sorted port list with ranges ("1-3,10").
func CompactPorts(ports []int) string {
	var b strings.Builder
	for i := 0; i < len(ports); {
		j := i
		for j+1 < len(ports) && ports[j+1] == ports[j]+1 {
			j++
		}
		if b.Len() > 0 {
			b.WriteByte(',')
		}
		b.WriteString(strconv.Itoa(ports[i]))
		if j > i {
			b.WriteString("-" + strconv.Itoa(ports[j]))
		}
		i = j + 1
	}
	return b.String()
}

// countAddresses estimates the addresses a batch reaches: a range counts
// its addresses, a name or an address one. A name resolving to several
// addresses can exceed the estimate: the engine then refuses the batch
// before connecting, and the sweep stops with its reason.
func countAddresses(targets []string) (int, error) {
	n := 0
	for _, t := range targets {
		if p, err := netip.ParsePrefix(strings.TrimSpace(t)); err == nil {
			bits := p.Addr().BitLen() - p.Bits()
			if bits > 16 {
				return 0, fmt.Errorf("range %s is too large for a sweep", t)
			}
			n += 1 << bits
		} else {
			n++
		}
	}
	return n, nil
}

// maxSweepBatches bounds one sweep (a /16 over every port would be millions
// of connections: such a survey is cut into several declared sweeps).
const maxSweepBatches = 4096

// SweepMaxAddresses is the most addresses one batch reaches: the smallest
// default address bound of the L2 engines (netinv-based engines such as
// udpdiscovery: 64; discovery: 256), so a batch is never refused for its
// size.
const SweepMaxAddresses = 64

// SweepGroup is the targets of one group of batches and, when a declared
// range was cut, the slice of it the batches probe (address_slice).
type SweepGroup struct {
	Targets []string
	Slice   string
	size    int
}

// SplitTargets cuts the targets into groups of at most max addresses. A
// range larger than max stays the target of its batches, so the decision
// point checks the declared asset exactly; each group carries a slice of it
// (sub-ranges of max addresses, inside the range) that the engine alone
// narrows to. Names and small targets are grouped as they are.
func SplitTargets(targets []string, max int) ([]SweepGroup, error) {
	if max < 1 {
		return nil, errors.New("invalid group size")
	}
	bits := 0
	for 1<<(bits+1) <= max {
		bits++
	}
	var groups []SweepGroup
	cur := SweepGroup{}
	for _, t := range targets {
		t = strings.TrimSpace(t)
		p, err := netip.ParsePrefix(t)
		if err != nil || p.Addr().BitLen()-p.Bits() <= bits {
			k, err := countAddresses([]string{t})
			if err != nil {
				return nil, err
			}
			if cur.size+k > max && len(cur.Targets) > 0 {
				groups, cur = append(groups, cur), SweepGroup{}
			}
			cur.Targets, cur.size = append(cur.Targets, t), cur.size+k
			continue
		}
		if _, err := countAddresses([]string{t}); err != nil {
			return nil, err
		}
		m := p.Masked()
		step := 1 << bits
		n := 1 << (m.Addr().BitLen() - m.Bits() - bits)
		a := m.Addr()
		for i := 0; i < n; i++ {
			groups = append(groups, SweepGroup{Targets: []string{t}, Slice: netip.PrefixFrom(a, m.Addr().BitLen()-bits).String(), size: step})
			for j := 0; j < step; j++ {
				a = a.Next()
			}
		}
	}
	if len(cur.Targets) > 0 {
		groups = append(groups, cur)
	}
	return groups, nil
}

// PlanSweep cuts ports into batches: each batch, times the addresses, stays
// within SweepMaxConnections, and at rate fits sweepTimeShare of ttl.
func PlanSweep(ports []int, addresses, rate int, ttl time.Duration) (size int, batches []string, err error) {
	if len(ports) == 0 {
		return 0, nil, errors.New("no port to sweep")
	}
	if addresses < 1 || rate < 1 {
		return 0, nil, errors.New("a sweep needs targets and a declared rate (rate_rps)")
	}
	byBudget := SweepMaxConnections / addresses
	byTime := int(float64(rate)*ttl.Seconds()*sweepTimeShare) / addresses
	size = min(byBudget, byTime)
	if size < 1 {
		return 0, nil, fmt.Errorf("%d address(es) at %d per second: not even one port per batch fits; narrow the targets or raise the rate", addresses, rate)
	}
	for i := 0; i < len(ports); i += size {
		batches = append(batches, CompactPorts(ports[i:min(i+size, len(ports))]))
	}
	return size, batches, nil
}

func newSweepID() string {
	var b [6]byte
	_, _ = rand.Read(b[:])
	return "sweep-" + hex.EncodeToString(b[:])
}

// sweepStart checks and records the sweep, then runs its batches in the
// background. Only L2 requests are swept: from L3 on, every request is
// approved on its own (its exact ports included).
func (s *Server) sweepStart(ctx context.Context, in SweepRequest) (any, error) {
	r := in.Request
	if err := r.Check(); err != nil {
		return nil, err
	}
	if model.Level(r.Level) != model.L2 {
		return nil, errors.New("a sweep runs at L2 only: from L3 on, each request is approved with its exact ports")
	}
	ports, err := ExpandPorts(in.Ports)
	if err != nil {
		return nil, err
	}
	if _, err := countAddresses(r.Targets); err != nil {
		return nil, err
	}
	rate, err := strconv.Atoi(strings.TrimSpace(r.Params["rate_rps"]))
	if err != nil {
		return nil, errors.New("a sweep needs a declared rate (rate_rps)")
	}
	// Large address ranges are cut into groups the engines accept (B46);
	// every group is then swept over the ports, batch by batch.
	groups, err := SplitTargets(r.Targets, SweepMaxAddresses)
	if err != nil {
		return nil, err
	}
	var batches []string
	var batchGroups []SweepGroup
	size := 0
	for _, g := range groups {
		sz, bs, err := PlanSweep(ports, g.size, rate, policy.DefaultTokenTTL)
		if err != nil {
			return nil, err
		}
		size = max(size, sz)
		for _, b := range bs {
			batches, batchGroups = append(batches, b), append(batchGroups, g)
		}
	}
	if len(batches) > maxSweepBatches {
		return nil, fmt.Errorf("%d batches: too large for one sweep (at most %d); narrow the targets or the ports", len(batches), maxSweepBatches)
	}
	id := newSweepID()
	view := SweepJSON{
		ID: id, By: r.As, Mandate: r.Mandate, Engine: r.Engine, Technique: r.Technique,
		Targets: append([]string(nil), r.Targets...), Ports: CompactPorts(ports), PortCount: len(ports),
		BatchSize: size, Batches: len(batches), State: "running", Started: s.clock.Now().UTC(), Results: []SweepBatchJSON{},
	}
	b := &s.sweeps
	b.mu.Lock()
	defer b.mu.Unlock()
	running := 0
	for _, x := range b.list {
		if x.view.State == "running" {
			running++
		}
	}
	if running >= 4 {
		return nil, errors.New("four sweeps are already running: wait for one to end or stop it")
	}
	// The declaration is journaled before any batch is submitted (fail
	// closed: no record, no sweep).
	if err := s.journal(ctx, "sweep.start", r.Mandate, id, r.As, map[string]string{
		"engine": r.Engine, "technique": r.Technique, "targets": strings.Join(r.Targets, ","),
		"ports": truncateField(view.Ports), "port_count": strconv.Itoa(len(ports)),
		"batches": strconv.Itoa(len(batches)), "batch_size": strconv.Itoa(size), "rate_rps": strconv.Itoa(rate),
	}); err != nil {
		return nil, fmt.Errorf("sweep not journaled, not started: %w", err)
	}
	if b.ctx == nil {
		b.ctx, b.cancel = context.WithCancel(context.Background())
	}
	rctx, stop := context.WithCancel(b.ctx)
	run := &sweepRun{view: view, batches: batches, groups: batchGroups, req: r, stop: stop}
	b.list = append(b.list, run)
	if len(b.list) > maxSweeps { // forget the oldest finished ones
		kept := b.list[:0]
		for i, x := range b.list {
			if x.view.State == "running" || len(b.list)-i <= maxSweeps {
				kept = append(kept, x)
			}
		}
		b.list = kept
	}
	b.wg.Add(1)
	go func() {
		defer b.wg.Done()
		s.sweepRun(rctx, run)
	}()
	return view, nil
}

// sweepRun submits the batches one after the other. The sweep stops at the
// first batch that is not executed (refused, failed, interrupted, kill
// switch): it never skips one silently.
func (s *Server) sweepRun(ctx context.Context, run *sweepRun) {
	b := &s.sweeps
	state, reason := "finished", ""
	for i, ports := range run.batches {
		if ctx.Err() != nil {
			state, reason = "stopped", "stopped by an operator or by the shutdown of ghostd"
			break
		}
		req := run.req
		req.ID, req.CreatedAt = "", nil
		req.Params = cloneMap(run.req.Params)
		if req.Params == nil {
			req.Params = map[string]string{}
		}
		req.Params["ports"] = ports
		if i < len(run.groups) {
			req.Targets = append([]string(nil), run.groups[i].Targets...)
			if run.groups[i].Slice != "" {
				req.Params[addrslice.Param] = run.groups[i].Slice
			}
		}
		req.Params[ParamSweep] = run.view.ID
		req.Params[ParamSweepBatch] = strconv.Itoa(i+1) + "/" + strconv.Itoa(len(run.batches))
		// Like an operation, a batch holds the shared lock: "verify" never
		// reads the ledger while a batch appends to it.
		s.op.RLock()
		out, err := s.submit(ctx, req)
		s.op.RUnlock()
		res := SweepBatchJSON{Ports: ports, Status: "error"}
		if sr, ok := out.(SubmitResult); ok {
			res.RequestID, res.Status = sr.Request.ID, sr.Status
			if sr.Result != nil {
				res.Summary = sr.Result.Summary
			}
			if err == nil && sr.Status != "executed" {
				err = fmt.Errorf("batch %d not executed (%s): %s", i+1, sr.Status, strings.Join(sr.Decision.Reasons, "; "))
			}
		}
		if err != nil {
			res.Error = err.Error()
		}
		b.mu.Lock()
		run.view.Results = append(run.view.Results, res)
		if err == nil {
			run.view.Done++
		}
		b.mu.Unlock()
		if err != nil {
			state, reason = "failed", err.Error()
			if ctx.Err() != nil {
				state = "stopped"
			}
			break
		}
	}
	now := s.clock.Now().UTC()
	b.mu.Lock()
	run.view.State, run.view.Error, run.view.Ended = state, reason, &now
	done := run.view.Done
	b.mu.Unlock()
	_ = s.journal(context.WithoutCancel(ctx), "sweep.end", run.req.Mandate, run.view.ID, run.req.As, map[string]string{
		"state": state, "done": strconv.Itoa(done), "batches": strconv.Itoa(len(run.batches)), "reason": truncateField(reason),
	})
}

// sweepStatus lists the sweeps, or one.
func (s *Server) sweepStatus(in SweepID) (any, error) {
	b := &s.sweeps
	b.mu.Lock()
	defer b.mu.Unlock()
	out := []SweepJSON{}
	for i := len(b.list) - 1; i >= 0; i-- {
		v := b.list[i].view
		v.Results = append([]SweepBatchJSON(nil), v.Results...)
		if in.ID == "" || v.ID == in.ID {
			out = append(out, v)
		}
	}
	if in.ID != "" && len(out) == 0 {
		return nil, fmt.Errorf("unknown sweep %q", in.ID)
	}
	return out, nil
}

// sweepStop stops a running sweep: the batch in progress is interrupted
// (its end journaled as execution.interrupted) and no other batch starts.
func (s *Server) sweepStop(ctx context.Context, who string, in SweepID) (any, error) {
	b := &s.sweeps
	b.mu.Lock()
	var run *sweepRun
	for _, x := range b.list {
		if x.view.ID == in.ID {
			run = x
		}
	}
	b.mu.Unlock()
	if run == nil {
		return nil, fmt.Errorf("unknown sweep %q", in.ID)
	}
	if err := s.journal(ctx, "sweep.stop", run.req.Mandate, run.view.ID, who, nil); err != nil {
		return nil, err
	}
	run.stop()
	return SweepID{ID: in.ID}, nil
}

// closeSweeps cancels the running sweeps and waits for them.
func (s *Server) closeSweeps() {
	b := &s.sweeps
	b.mu.Lock()
	if b.cancel != nil {
		b.cancel()
	}
	b.mu.Unlock()
	b.wg.Wait()
}

func truncateField(v string) string {
	if len(v) > 256 {
		return v[:256] + "…"
	}
	return v
}
