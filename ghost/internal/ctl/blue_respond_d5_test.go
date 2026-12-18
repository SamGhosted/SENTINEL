// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package ctl

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/respond"
)

// apiWorld switches the response executor of the rig's world to the
// enforcement APIs.
func apiWorld(t *testing.T, r *rig, endpoints map[string]any) {
	t.Helper()
	p := filepath.Join(r.data, WorldFile)
	b, _ := os.ReadFile(p)
	var w map[string]any
	if err := json.Unmarshal(b, &w); err != nil {
		t.Fatal(err)
	}
	resp := w["blue"].(map[string]any)["response"].(map[string]any)
	resp["executor"], resp["endpoints"] = "api", endpoints
	b, _ = json.Marshal(w)
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
}

// The api executor needs its token from the environment (never from
// world.json); with it, the response request covers the API's port only,
// and still goes through the decision point.
func TestBlueAPIExecutorConfiguration(t *testing.T) {
	r := rigRespond(t, autoBlock, nil)
	apiWorld(t, r, map[string]any{"address-block": map[string]any{"url": "https://fw.acme.example:8443/ghost/v1"}})
	if _, err := NewServer(context.Background(), r.cfg()); err == nil || !strings.Contains(err.Error(), "GHOST_BLUE_ENFORCE_TOKEN_ADDRESS_BLOCK") {
		t.Fatalf("started without the API token: %v", err)
	}
	cfg := r.cfg()
	cfg.Getenv = func(k string) string {
		if k == respond.TokenEnv(respond.ActionAddressBlock) {
			return "tok-123"
		}
		return ""
	}
	s, err := NewServer(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer r.stop(s)
	if st := r.status(s); st.Response.Executor != respond.ExecutorAPI {
		t.Fatalf("executor %q", st.Response.Executor)
	}
	if r.ledgerHas(s, "tok-123") {
		t.Fatal("token in the ledger")
	}

	// Endpoints that would reach another host are refused at start.
	r2 := rigRespond(t, autoBlock, nil)
	apiWorld(t, r2, map[string]any{"address-block": map[string]any{"url": "https://evil.example/ghost/v1"}})
	cfg2 := r2.cfg()
	cfg2.Getenv = cfg.Getenv
	if _, err := NewServer(context.Background(), cfg2); err == nil || !strings.Contains(err.Error(), "enforcement point") {
		t.Fatalf("endpoint on another host: %v", err)
	}
}

// The token of a response covers the enforcement API's port; a release
// applies only to an applied response and only for its operators.
func TestBlueReleaseOperation(t *testing.T) {
	r := rigRespond(t, autoBlock, nil)
	s := startRespond(t, r)
	defer r.stop(s)
	res, err := r.ingestFull(s, "forwarder-1", r.failures(20, "203.0.113.5")...)
	if err != nil || len(res.Responses) != 1 {
		t.Fatalf("%+v %v", res, err)
	}
	resp := res.Responses[0]
	if resp.Request.Params["ports"] != "443" || resp.Request.Params["protocols"] != "tcp" {
		t.Fatalf("token scope not in the request: %v", resp.Request.Params)
	}
	// A response declares its rate: otherwise its token would reserve the
	// whole mandate budget until it expires and the release would be
	// refused (found in the laboratory with a real enforcement bridge).
	if resp.Request.Params["rate_rps"] != "1" {
		t.Fatalf("response without a declared rate: %v", resp.Request.Params)
	}
	// Awaiting approval: nothing applied, nothing to release.
	if _, err := r.op(s, OpBlueRelease, "alice", BlueResponseID{ID: resp.ID}); err == nil || !strings.Contains(err.Error(), "only an applied response") {
		t.Fatalf("release of a response not applied: %v", err)
	}
	if _, err := r.op(s, OpBlueRelease, "", BlueResponseID{ID: resp.ID}); err == nil {
		t.Fatal("anonymous release")
	}
	if _, err := r.op(s, OpBlueRelease, "alice", BlueResponseID{ID: "resp-unknown"}); err == nil {
		t.Fatal("unknown response")
	}
	// The halt shows what stays applied (nothing here).
	raw, err := r.op(s, OpBlueHalt, "soc", BlueHaltRequest{Reason: "drill"})
	if err != nil || !strings.Contains(string(raw), `"active":[]`) || !strings.Contains(string(raw), `"halted":true`) {
		t.Fatalf("%s %v", raw, err)
	}
}

// Multi-client (D8): a response names an address, an account or a host of
// its client; it is listed, and shown by the status and the emergency stop,
// only to who may read its organization.
func TestBlueResponsesPerOrganization(t *testing.T) {
	r := rigRespond(t, autoBlock, nil)
	r.patchWorld(func(_, b map[string]any) {
		b["analysts"] = []map[string]any{{"subject": "ana-acme", "orgs": []string{"acme"}}, {"subject": "ana-other", "orgs": []string{"other"}}}
	})
	s := startRespond(t, r)
	defer r.stop(s)
	res, err := r.ingestFull(s, "forwarder-1", r.failures(20, "203.0.113.5")...)
	if err != nil || len(res.Responses) != 1 || res.Responses[0].Org != "acme" {
		t.Fatalf("%+v %v", res, err)
	}
	list := func(who string) []ResponseJSON {
		t.Helper()
		raw, err := r.op(s, OpBlueResponses, who, BlueResponsesRequest{})
		if err != nil {
			t.Fatalf("%s: %v", who, err)
		}
		var out []ResponseJSON
		if err := json.Unmarshal(raw, &out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	for _, who := range []string{"ana-other", "stranger"} {
		if got := list(who); len(got) != 0 {
			t.Fatalf("%s sees another organization's responses: %+v", who, got)
		}
	}
	for _, who := range []string{"ana-acme", "root-admin"} {
		if got := list(who); len(got) != 1 {
			t.Fatalf("%s: %+v", who, got)
		}
	}
	// The active list filters the same way (here through the helper, the
	// response being only proposed in this rig).
	rs := s.blue.Responder.List("", 0)
	if len(s.readableResponses("ana-other", rs, 0)) != 0 || len(s.readableResponses("ana-acme", rs, 0)) != 1 {
		t.Fatal("readableResponses")
	}
}
