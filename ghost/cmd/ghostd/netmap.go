// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/SamGhosted/SENTINEL/ghost/internal/ctl"
	"github.com/SamGhosted/SENTINEL/ghost/internal/engines/discovery"
	"github.com/SamGhosted/SENTINEL/ghost/internal/engines/fingerprint"
	"github.com/SamGhosted/SENTINEL/ghost/internal/finding"
	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
	"github.com/SamGhosted/SENTINEL/ghost/internal/netmap"
)

// cmdNetmap maps a network range from one objective (docs/ghost/CARTOGRAPHIE-RESEAU.md).
// It plans the discovery and fingerprint requests itself, but acts only by
// submitting them to the running core ("ghostd serve"): decision point,
// execution token, egress and journal apply to every one of them. It opens no
// socket towards the network. The first refusal stops the run (no map).
func cmdNetmap(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := newFlags("netmap", stderr)
	c := addCommon(fs)
	rng := fs.String("range", "", "network `range` (CIDR or address), exactly an asset of the mandate (required)")
	mandateID := fs.String("mandate", "", "mandate `id` covering the range (required)")
	as := fs.String("as", "", "requester (an operator of the mandate) (required)")
	ports := fs.String("ports", "", "TCP `ports` to look at, comma separated (default: a list of usual service ports; at most 32)")
	httpPorts := fs.String("http-ports", "", "extra `ports` to read as HTTP when found open")
	rate := fs.Int("rate", netmap.DefaultRate, "connections per second asked for (at most 20)")
	maxHosts := fs.Int("max-hosts", netmap.DefaultMaxHosts, "largest range accepted, in addresses (at most 1024)")
	format := fs.String("format", "text", "output `format`: text, json (the map) or findings (findings set, for \"ghostd report\")")
	out := fs.String("out", "", "write to this `file` (created, mode 0600); default standard output")
	run := fs.String("run-id", "", "run identifier (default: derived from the range)")
	if fs.Parse(args) != nil || fs.NArg() != 0 {
		return exitUsage
	}
	if *rng == "" || *mandateID == "" || *as == "" {
		fmt.Fprintln(stderr, "netmap needs -range, -mandate and -as")
		return exitUsage
	}
	if *format != "text" && *format != "json" && *format != "findings" {
		fmt.Fprintf(stderr, "unknown format %q (text, json or findings)\n", *format)
		return exitUsage
	}
	pl, err := parsePorts(*ports)
	if err != nil {
		return fail(stderr, err)
	}
	hp, err := parsePorts(*httpPorts)
	if err != nil {
		return fail(stderr, err)
	}
	runID := *run
	if runID == "" {
		sum := sha256.Sum256([]byte(*mandateID + "\x00" + *rng))
		runID = "nm-" + hex.EncodeToString(sum[:4])
	}
	d := &netmap.Driver{
		// Plan only: these engine values hold no egress and open no socket.
		Discovery: discovery.New(discovery.Config{}), Fingerprint: fingerprint.New(fingerprint.Config{}),
		Submit: func(ctx context.Context, req model.ActionRequest) (netmap.Outcome, error) {
			data, err := ctl.Call(ctx, c.socket(), ctl.OpSubmit, *as, ctl.RequestOf(req))
			if err != nil {
				return netmap.Outcome{}, err
			}
			var res ctl.SubmitResult
			if err := json.Unmarshal(data, &res); err != nil {
				return netmap.Outcome{}, err
			}
			o := netmap.Outcome{Status: res.Status, Reasons: res.Decision.Reasons}
			if res.Result != nil {
				o.Evidence = []byte(res.Result.Evidence)
			}
			return o, nil
		},
	}
	data, m, err := d.Map(ctx, netmap.Params{
		MandateID: *mandateID, RequestedBy: *as, Range: *rng, Ports: pl, HTTPPorts: hp,
		Rate: *rate, MaxHosts: *maxHosts, RunID: runID,
	})
	if err != nil {
		return fail(stderr, err)
	}
	var b []byte
	switch *format {
	case "json":
		b = data
	case "text":
		b = []byte(netmap.RenderText(m))
	default:
		batch, err := netmap.Findings(data)
		if err != nil {
			return fail(stderr, err)
		}
		basis := sha256.Sum256([]byte("ghost.netmap.demand\x00" + *mandateID + "\x00" + m.Range))
		set, err := finding.NewSet(finding.Source{
			Engine: netmap.Name, Technique: netmap.Technique, Targets: []string{m.Range}, Basis: hex.EncodeToString(basis[:]),
		}, batch)
		if err != nil {
			return fail(stderr, err)
		}
		if b, err = set.Marshal(); err != nil {
			return fail(stderr, err)
		}
	}
	if err := emit(*out, b, stdout); err != nil {
		return fail(stderr, err)
	}
	return exitOK
}

func parsePorts(s string) ([]int, error) {
	if strings.TrimSpace(s) == "" {
		return nil, nil
	}
	var out []int
	for _, f := range strings.Split(s, ",") {
		n, err := strconv.Atoi(strings.TrimSpace(f))
		if err != nil || n < 1 || n > 65535 {
			return nil, fmt.Errorf("invalid port %q", f)
		}
		out = append(out, n)
	}
	return out, nil
}
