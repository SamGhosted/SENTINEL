// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"

	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/corpus"
	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/detect"
)

// cmdBlueCorpus replays the corpus (B16) on the built-in rules, offline,
// and prints precision, recall, false positives and latency per rule.
// Exit 3 when a scenario misses an expected rule.
func cmdBlueCorpus(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := newFlags("blue corpus", stderr)
	format := fs.String("format", "text", "text or json")
	if fs.Parse(args) != nil || fs.NArg() != 0 {
		return exitUsage
	}
	rs, err := detect.Settings{}.Build()
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 1
	}
	rep, err := corpus.Replay(ctx, rs, corpus.Scenarios())
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 1
	}
	if *format == "json" {
		b, _ := json.MarshalIndent(rep, "", "  ")
		fmt.Fprintln(stdout, string(b))
	} else {
		fmt.Fprint(stdout, rep.Text())
	}
	for _, s := range rep.Scenarios {
		if len(s.Missed) > 0 {
			return 3
		}
	}
	return exitOK
}
