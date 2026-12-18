// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/monitor"
	"github.com/SamGhosted/SENTINEL/ghost/internal/ctl"
)

// cmdBlueMetrics prints the health and counters of the blue module in the
// Prometheus text format, for the textfile collector of node_exporter (or
// any agent that reads that format). GHOST opens no extra listening port:
// the supervisor runs this command, or reads the file it writes.
func cmdBlueMetrics(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := newFlags("blue metrics", stderr)
	c := addCommon(fs)
	as := fs.String("as", "", "who asks the counters (journaled if refused); its organizations bound the sources shown")
	out := fs.String("out", "", "write to this `file` atomically (textfile collector) instead of stdout")
	if fs.Parse(args) != nil || fs.NArg() != 0 {
		return exitUsage
	}
	raw, code := call(ctx, c, ctl.OpBlueHealth, "", nil, stdout, stderr)
	if code != exitOK {
		return code
	}
	var h ctl.BlueHealth
	if err := json.Unmarshal(raw, &h); err != nil {
		return fail(stderr, err)
	}
	raw, code = call(ctx, c, ctl.OpBlueStatus, *as, nil, stdout, stderr)
	if code != exitOK {
		return code
	}
	var st ctl.BlueStatus
	if err := json.Unmarshal(raw, &st); err != nil {
		return fail(stderr, err)
	}
	text := promMetrics(h, st)
	if *out == "" {
		fmt.Fprint(stdout, text)
		return exitOK
	}
	if err := writeAtomic(*out, []byte(text)); err != nil {
		return fail(stderr, err)
	}
	return exitOK
}

// promMetrics renders the exposition. Only names, fixed reasons and
// numbers: no event content.
func promMetrics(h ctl.BlueHealth, st ctl.BlueStatus) string {
	var b strings.Builder
	family := func(name, typ, help string) {
		fmt.Fprintf(&b, "# HELP %s %s\n# TYPE %s %s\n", name, help, name, typ)
	}
	sample := func(name string, v any, labels ...string) {
		b.WriteString(name)
		if len(labels) > 0 {
			b.WriteByte('{')
			for i := 0; i+1 < len(labels); i += 2 {
				if i > 0 {
					b.WriteByte(',')
				}
				fmt.Fprintf(&b, "%s=\"%s\"", labels[i], promEscape(labels[i+1]))
			}
			b.WriteByte('}')
		}
		fmt.Fprintf(&b, " %v\n", v)
	}
	bit := func(ok bool) int {
		if ok {
			return 1
		}
		return 0
	}

	family("ghost_blue_healthy", "gauge", "1 if every health check passes, 0 if the instance is degraded.")
	sample("ghost_blue_healthy", bit(h.Status == "ok"))
	family("ghost_blue_check_ok", "gauge", "1 if this health check passes.")
	checks := append([]ctl.HealthCheck{}, h.Checks...)
	sort.Slice(checks, func(i, j int) bool { return checks[i].Name < checks[j].Name })
	for _, c := range checks {
		sample("ghost_blue_check_ok", bit(c.OK), "check", c.Name)
	}

	sources := append(st.Sources[:0:0], st.Sources...)
	sort.Slice(sources, func(i, j int) bool { return sources[i].Source < sources[j].Source })
	family("ghost_blue_source_received_total", "counter", "Records received from the source.")
	for _, s := range sources {
		sample("ghost_blue_source_received_total", s.Received, "source", s.Source, "org", s.Org)
	}
	family("ghost_blue_source_accepted_total", "counter", "Records accepted from the source.")
	for _, s := range sources {
		sample("ghost_blue_source_accepted_total", s.Accepted, "source", s.Source, "org", s.Org)
	}
	family("ghost_blue_source_rejected_total", "counter", "Records refused, by fixed reason.")
	for _, s := range sources {
		reasons := make([]string, 0, len(s.Rejected))
		for r := range s.Rejected {
			reasons = append(reasons, string(r))
		}
		sort.Strings(reasons)
		for _, r := range reasons {
			sample("ghost_blue_source_rejected_total", s.Rejected[monitor.Reason(r)], "source", s.Source, "org", s.Org, "reason", r)
		}
	}
	family("ghost_blue_source_batches_refused_total", "counter", "Whole batches refused (mandate, kill switch, size).")
	for _, s := range sources {
		sample("ghost_blue_source_batches_refused_total", s.BatchesRefused, "source", s.Source, "org", s.Org)
	}
	family("ghost_blue_source_last_batch_timestamp_seconds", "gauge", "Unix time of the last accepted batch (0: none yet).")
	for _, s := range sources {
		var ts int64
		if !s.LastBatch.IsZero() {
			ts = s.LastBatch.Unix()
		}
		sample("ghost_blue_source_last_batch_timestamp_seconds", ts, "source", s.Source, "org", s.Org)
	}

	if st.Scope == "instance" {
		d := st.Detection
		family("ghost_blue_alerts_pending", "gauge", "Alerts waiting for the ledger.")
		sample("ghost_blue_alerts_pending", d.Pending)
		family("ghost_blue_alerts_journaled_total", "counter", "Alerts journaled.")
		sample("ghost_blue_alerts_journaled_total", d.Journaled)
		family("ghost_blue_alerts_dropped_total", "counter", "Alerts not queued because the queue was full.")
		sample("ghost_blue_alerts_dropped_total", d.Dropped)
		family("ghost_blue_detection_evicted_total", "counter", "Live entity states evicted by the memory bound.")
		sample("ghost_blue_detection_evicted_total", d.Evicted)
	}
	return b.String()
}

// promEscape escapes a label value (backslash, double quote, line feed).
func promEscape(s string) string {
	return strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`).Replace(s)
}

// writeAtomic writes through a temporary file in the same directory and a
// rename, so a reader never sees half a file.
func writeAtomic(path string, data []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".ghost-metrics-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp) // no-op after the rename
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Chmod(0o644); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
