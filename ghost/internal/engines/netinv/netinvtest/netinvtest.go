// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

// Package netinvtest runs a netinv engine against a local fake service in
// tests: the full Plan/Execute path (token check, budget, pacing, report),
// with an opener that dials directly instead of the egress controller (which
// refuses loopback by design). Test use only.
package netinvtest

import (
	"context"
	"net"
	"strconv"
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/egress"
	"github.com/SamGhosted/SENTINEL/ghost/internal/engines/netinv"
	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
	"github.com/SamGhosted/SENTINEL/ghost/internal/orchestrator"
)

type directDialer struct{}

func (directDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	return (&net.Dialer{}).DialContext(ctx, network, address)
}
func (directDialer) Close() {}

// Opener dials directly. It stands in for the egress controller in tests.
type Opener struct{}

// OpenDialer implements egress.Opener.
func (Opener) OpenDialer(context.Context, model.ExecutionToken) (egress.Dialer, error) {
	return directDialer{}, nil
}

// Run plans one request for the host of hostport, builds the matching token
// (that port, the given network) and executes it. It returns the evidence.
func Run(t *testing.T, eng *netinv.Engine, hostport, network string, params map[string]string) []byte {
	t.Helper()
	res, err := TryRun(eng, hostport, network, params)
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	return res
}

// TryRun is Run returning the error instead of failing the test.
func TryRun(eng *netinv.Engine, hostport, network string, params map[string]string) ([]byte, error) {
	host, portStr, err := net.SplitHostPort(hostport)
	if err != nil {
		return nil, err
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		return nil, err
	}
	p := map[string]string{"run_id": "test"}
	for k, v := range params {
		p[k] = v
	}
	reqs, err := eng.Plan(context.Background(), orchestrator.Objective{
		MandateID: "m", RequestedBy: "alice", Targets: []string{host}, Params: p,
	})
	if err != nil {
		return nil, err
	}
	req := reqs[0]
	tok := model.ExecutionToken{
		RequestID: req.ID, RequestDigest: req.Digest(), MandateID: "m",
		Addresses: []string{host}, Ports: []int{port}, Protocols: []string{network},
		MaxRate: 20, ExpiresAt: time.Now().Add(time.Minute),
	}
	res, err := eng.Execute(context.Background(), tok, req)
	if err != nil {
		return nil, err
	}
	return res.Evidence, nil
}
