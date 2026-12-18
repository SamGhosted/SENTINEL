// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/agentupdate"
	"github.com/SamGhosted/SENTINEL/ghost/internal/pqsig"
)

const labelAgentRelease = "ghost.agentrelease.mldsa65.v1"

// cmdAgentRelease signs agent versions and drives their rollout (B7).
//
//	ghostd agent-release sign  -in PROG -version V -platform linux/amd64 -key KEY -out MANIFEST
//	ghostd agent-release start -manifest M -agents a,b,c -state ROLLOUT.json
//	ghostd agent-release step  -state ROLLOUT.json -reports REPORTS.json
//
// REPORTS.json maps each agent to {"version": "...", "heartbeat": RFC 3339}
// (what the console shows for its agents).
func cmdAgentRelease(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		return exitUsage
	}
	fs := newFlags("agent-release "+args[0], stderr)
	in := fs.String("in", "", "agent program")
	ver := fs.String("version", "", "version (semver)")
	platform := fs.String("platform", "", "GOOS/GOARCH")
	key := fs.String("key", "", "publisher's base64 Ed25519 key file (the hybrid key is derived)")
	out := fs.String("out", "", "manifest to write")
	manifest := fs.String("manifest", "", "signed manifest")
	agents := fs.String("agents", "", "agents, comma-separated")
	canary := fs.Int("canary", 1, "agents in the canary wave")
	state := fs.String("state", "", "rollout state file")
	reports := fs.String("reports", "", "agents' versions and heartbeats (JSON)")
	if fs.Parse(args[1:]) != nil || fs.NArg() != 0 {
		return exitUsage
	}
	now := time.Now().UTC()
	switch args[0] {
	case "sign":
		if *in == "" || *ver == "" || *platform == "" || *key == "" || *out == "" {
			return exitUsage
		}
		prog, err := os.ReadFile(*in) // #nosec G304 -- publisher's file
		if err != nil {
			return fail(stderr, err)
		}
		priv, err := readKey(*key)
		if err != nil {
			return fail(stderr, err)
		}
		hk, err := pqsig.FromEd25519(priv, labelAgentRelease)
		if err != nil {
			return fail(stderr, err)
		}
		r, err := agentupdate.Sign(prog, *ver, *platform, hk, now)
		if err != nil {
			return fail(stderr, err)
		}
		b, _ := json.MarshalIndent(r, "", "  ")
		if err := os.WriteFile(*out, append(b, '\n'), 0o644); err != nil { // #nosec G306 G703 -- public manifest, path chosen by the publisher
			return fail(stderr, err)
		}
		fmt.Fprintf(stdout, "version %s (%s) signée : %s\n", r.Version, r.Platform, *out)
		return exitOK
	case "start":
		if *manifest == "" || *agents == "" || *state == "" {
			return exitUsage
		}
		var r agentupdate.Release
		if err := readJSON(*manifest, &r); err != nil {
			return fail(stderr, err)
		}
		ro := agentupdate.NewRollout(r, strings.Split(*agents, ","), now)
		ro.Waves = agentupdate.Waves(strings.Split(*agents, ","), *canary)
		return saveRollout(*state, ro, stdout, stderr)
	case "step":
		if *state == "" || *reports == "" {
			return exitUsage
		}
		var ro agentupdate.Rollout
		if err := readJSON(*state, &ro); err != nil {
			return fail(stderr, err)
		}
		var raw map[string]struct {
			Version   string    `json:"version"`
			Heartbeat time.Time `json:"heartbeat"`
		}
		if err := readJSON(*reports, &raw); err != nil {
			return fail(stderr, err)
		}
		reps := map[string]agentupdate.Report{}
		for a, r := range raw {
			reps[a] = agentupdate.Report{Version: r.Version, Heartbeat: r.Heartbeat}
		}
		ro = ro.Step(reps, now)
		code := saveRollout(*state, ro, stdout, stderr)
		if ro.State == agentupdate.StateWithdrawn {
			return 1
		}
		return code
	}
	return exitUsage
}

func saveRollout(path string, ro agentupdate.Rollout, stdout, stderr io.Writer) int {
	b, _ := json.MarshalIndent(ro, "", "  ")
	if err := os.WriteFile(path, append(b, '\n'), 0o600); err != nil {
		return fail(stderr, err)
	}
	switch ro.State {
	case agentupdate.StateWithdrawn:
		fmt.Fprintf(stdout, "version %s RETIRÉE : %s\n", ro.Release.Version, ro.Reason)
	case agentupdate.StateDone:
		fmt.Fprintf(stdout, "version %s déployée sur tous les agents\n", ro.Release.Version)
	default:
		w := ro.Waves[ro.Current]
		fmt.Fprintf(stdout, "version %s : vague %s (%d agent(s)) en cours\n", ro.Release.Version, w.Name, len(w.Agents))
	}
	return exitOK
}
