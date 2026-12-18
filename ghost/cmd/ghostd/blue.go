// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/analyst"
	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/cases"
	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/detect"
	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/hunt"
	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/improve"
	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/investigate"
	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/metrics"
	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/monitor"
	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/ocsf"
	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/store"
	"github.com/SamGhosted/SENTINEL/ghost/internal/ctl"
	"github.com/SamGhosted/SENTINEL/ghost/internal/modules/blue"
	"github.com/SamGhosted/SENTINEL/ghost/internal/msp"
)

const (
	// Records per request and bytes per request, below the server's bounds
	// (monitor.DefaultMaxBatch records, 2 MiB per request line).
	ingestMaxRecords = monitor.DefaultMaxBatch
	ingestMaxBytes   = 1 << 20
	// A line longer than this cannot be a valid record (monitor ceiling).
	ingestMaxLine = monitor.MaxRecordBytesCeiling
)

func cmdBlue(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "usage: ghostd blue corpus|status|health|metrics|quarantine|sigma|ingest|alerts|query|hunt|case|feedback|tuning|exercise|scenario|regress|report|coverage|intel|investigate|dashboard|responses|respond|release|halt|resume ...")
		return exitUsage
	}
	switch args[0] {
	case "corpus":
		return cmdBlueCorpus(ctx, args[1:], stdout, stderr)
	case "query":
		return cmdBlueQuery(ctx, args[1:], stdout, stderr)
	case "coverage":
		return cmdBlueCoverage(ctx, args[1:], stdout, stderr)
	case "series":
		return cmdBlueSeries(ctx, args[1:], stdout, stderr)
	case "ack", "oncall":
		fs := newFlags("blue "+args[0], stderr)
		c := addCommon(fs)
		as := fs.String("as", "", "who takes the alert (a person of the on-call chain)")
		alert := fs.String("alert", "", "ack: the alert taken in charge")
		set := fs.String("set", "", "oncall: replace the rota with this JSON `file` (instance administrators)")
		if fs.Parse(args[1:]) != nil || fs.NArg() != 0 || (args[0] == "ack" && (*alert == "" || *as == "")) {
			fs.Usage()
			return exitUsage
		}
		op, payload := ctl.OpBlueOnCall, any(nil)
		switch {
		case args[0] == "ack":
			op, payload = ctl.OpBlueAck, ctl.BlueAckRequest{Alert: *alert}
		case *set != "":
			raw, err := os.ReadFile(*set) // #nosec G304 G703 -- chosen by the administrator
			if err != nil {
				fmt.Fprintln(stderr, "error:", err)
				return exitUsage
			}
			op, payload = ctl.OpBlueOnCallSet, json.RawMessage(raw)
		}
		data, code := call(ctx, c, op, *as, payload, stdout, stderr)
		if code == exitOK {
			printJSON(stdout, data)
		}
		return code
	case "queue", "claim", "escalate", "time", "queue-report", "grant", "revoke", "grants":
		return cmdBlueQueue(ctx, args[0], args[1:], stdout, stderr)
	case "health":
		fs := newFlags("blue health", stderr)
		c := addCommon(fs)
		if fs.Parse(args[1:]) != nil || fs.NArg() != 0 {
			return exitUsage
		}
		data, code := call(ctx, c, ctl.OpBlueHealth, "", nil, stdout, stderr)
		if code != exitOK {
			return code
		}
		printJSON(stdout, data)
		var h ctl.BlueHealth
		if err := json.Unmarshal(data, &h); err != nil || h.Status != "ok" {
			return exitError // degraded: a supervisor alerts or fails over
		}
		return exitOK
	case "sigma":
		// Offline: reads one Sigma rule (JSON, e.g. from yq -o=json) and
		// prints the GHOST rule to review and add to world.json, or why it
		// cannot be translated exactly. Nothing is loaded.
		fs := newFlags("blue sigma", stderr)
		in := fs.String("in", "", "Sigma rule in JSON (`file`, - for stdin)")
		if fs.Parse(args[1:]) != nil || fs.NArg() != 0 || *in == "" {
			fs.Usage()
			return exitUsage
		}
		raw, err := readInput(*in, stdin)
		if err != nil {
			return fail(stderr, err)
		}
		spec, err := detect.FromSigma(raw)
		if err != nil {
			return fail(stderr, err)
		}
		out, _ := json.MarshalIndent(spec, "", "  ")
		fmt.Fprintln(stdout, string(out))
		return exitOK
	case "metrics":
		return cmdBlueMetrics(ctx, args[1:], stdout, stderr)
	case "quarantine":
		fs := newFlags("blue quarantine", stderr)
		c := addCommon(fs)
		as := fs.String("as", "", "who reads (journaled before anything is shown)")
		source := fs.String("source", "", "source `id` whose refused records to show")
		if fs.Parse(args[1:]) != nil || fs.NArg() != 0 || *source == "" || *as == "" {
			fs.Usage()
			return exitUsage
		}
		data, code := call(ctx, c, ctl.OpBlueQuarantine, *as, ctl.BlueQuarantineRequest{Source: *source}, stdout, stderr)
		if code == exitOK {
			printJSON(stdout, data)
		}
		return code
	case "hunt":
		return cmdBlueHunt(ctx, args[1:], stdin, stdout, stderr)
	case "case":
		return cmdBlueCase(ctx, args[1:], stdin, stdout, stderr)
	case "feedback", "tuning", "exercise", "scenario", "regress", "report":
		return cmdBlueImprove(ctx, args, stdin, stdout, stderr)
	case "intel":
		fs := newFlags("blue intel reload", stderr)
		c := addCommon(fs)
		as := fs.String("as", "", "instance administrator (journaled)")
		if len(args) < 2 || args[1] != "reload" || fs.Parse(args[2:]) != nil || fs.NArg() != 0 || *as == "" {
			fmt.Fprintln(stderr, "usage: ghostd blue intel reload -as ADMIN")
			return exitUsage
		}
		data, code := call(ctx, c, ctl.OpBlueIntelReload, *as, nil, stdout, stderr)
		if code == exitOK {
			printJSON(stdout, data)
		}
		return code
	case "investigate":
		fs := newFlags("blue investigate", stderr)
		c := addCommon(fs)
		as := fs.String("as", "", "who investigates (journaled before anything is shown)")
		alert := fs.String("alert", "", "alert `id` (ghostd blue alerts)")
		if fs.Parse(args[1:]) != nil || fs.NArg() != 0 || *alert == "" || *as == "" {
			fs.Usage()
			return exitUsage
		}
		data, code := call(ctx, c, ctl.OpBlueInvestigate, *as, ctl.BlueInvestigateRequest{Alert: *alert}, stdout, stderr)
		if code == exitOK {
			printJSON(stdout, data)
		}
		return code
	case "analyze":
		fs := newFlags("blue analyze", stderr)
		c := addCommon(fs)
		as := fs.String("as", "", "who asks (journaled before anything is shown)")
		alert := fs.String("alert", "", "alert `id` (ghostd blue alerts)")
		asJSON := fs.Bool("json", false, "print JSON instead of text")
		if fs.Parse(args[1:]) != nil || fs.NArg() != 0 || *alert == "" || *as == "" {
			fs.Usage()
			return exitUsage
		}
		data, code := call(ctx, c, ctl.OpBlueAnalyze, *as, ctl.BlueInvestigateRequest{Alert: *alert}, stdout, stderr)
		if code != exitOK {
			return code
		}
		if *asJSON {
			printJSON(stdout, data)
			return exitOK
		}
		var an analyst.Analysis
		if err := json.Unmarshal(data, &an); err != nil {
			return fail(stderr, err)
		}
		fmt.Fprint(stdout, analysisText(an))
		return exitOK
	case "dashboard":
		fs := newFlags("blue dashboard", stderr)
		c := addCommon(fs)
		as := fs.String("as", "", "who asks (journaled if refused)")
		window := fs.Int("window", 60, "period in minutes (1 to 1440)")
		asJSON := fs.Bool("json", false, "print JSON instead of text")
		if fs.Parse(args[1:]) != nil || fs.NArg() != 0 {
			return exitUsage
		}
		data, code := call(ctx, c, ctl.OpBlueDashboard, *as, ctl.BlueDashboardRequest{WindowMinutes: *window}, stdout, stderr)
		if code != exitOK {
			return code
		}
		if *asJSON {
			printJSON(stdout, data)
			return exitOK
		}
		var d investigate.Dashboard
		if err := json.Unmarshal(data, &d); err != nil {
			return fail(stderr, err)
		}
		fmt.Fprint(stdout, d.Text())
		return exitOK
	case "responses", "respond", "release", "halt", "resume":
		return cmdBlueResponse(ctx, args[0], args[1:], stdout, stderr)
	case "alerts":
		fs := newFlags("blue alerts", stderr)
		c := addCommon(fs)
		as := fs.String("as", "", "who asks (journaled if refused)")
		minSev := fs.String("min", "", "minimum severity: info, low, medium, high, critical")
		limit := fs.Int("limit", 100, "at most this many alerts, newest first (1 to 1000)")
		if fs.Parse(args[1:]) != nil || fs.NArg() != 0 {
			return exitUsage
		}
		data, code := call(ctx, c, ctl.OpBlueAlerts, *as, ctl.BlueAlertsRequest{MinSeverity: *minSev, Limit: *limit}, stdout, stderr)
		if code == exitOK {
			printJSON(stdout, data)
		}
		return code
	case "status":
		fs := newFlags("blue status", stderr)
		c := addCommon(fs)
		as := fs.String("as", "", "who asks (journaled if refused)")
		if fs.Parse(args[1:]) != nil || fs.NArg() != 0 {
			return exitUsage
		}
		data, code := call(ctx, c, ctl.OpBlueStatus, *as, nil, stdout, stderr)
		if code == exitOK {
			printJSON(stdout, data)
		}
		return code
	case "sources":
		// A4: health and freshness of each source (last event, lag,
		// rate, refusals, quarantine, connector errors).
		fs := newFlags("blue sources", stderr)
		c := addCommon(fs)
		as := fs.String("as", "", "who asks (journaled if refused)")
		if fs.Parse(args[1:]) != nil || fs.NArg() != 0 {
			return exitUsage
		}
		data, code := call(ctx, c, ctl.OpBlueSourcesHealth, *as, nil, stdout, stderr)
		if code == exitOK {
			printJSON(stdout, data)
		}
		return code
	case "ingest":
		return cmdBlueIngest(ctx, args[1:], stdin, stdout, stderr)
	default:
		fmt.Fprintln(stderr, "usage: ghostd blue status|sources|health|ingest|alerts|query|hunt|case|feedback|tuning|exercise|scenario|regress|report|coverage|intel|investigate|dashboard|responses|respond|release|halt|resume ...")
		return exitUsage
	}
}

// cmdBlueIngest sends a JSON Lines file of records (one event per line) for a
// declared source, in bounded batches. A line that is not JSON is still sent,
// as a JSON string, so that the server refuses and counts it: every line of
// the file is accounted for in the ledger. Empty lines are skipped.
func cmdBlueIngest(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := newFlags("blue ingest", stderr)
	c := addCommon(fs)
	in := fs.String("in", "", "JSON Lines `file` of records, or - for standard input")
	source := fs.String("source", "", "declared source `id` (world.json blue.sources)")
	as := fs.String("as", "", "identity of the forwarder")
	if fs.Parse(args) != nil || fs.NArg() != 0 || *in == "" || *source == "" || *as == "" {
		fs.Usage()
		return exitUsage
	}
	var r io.Reader = stdin
	if *in != "-" {
		f, err := os.Open(*in) // #nosec G304 -- the operator's file
		if err != nil {
			return fail(stderr, err)
		}
		defer func() { _ = f.Close() }()
		r = f
	}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64<<10), ingestMaxLine+1)

	var batch []json.RawMessage
	size, line := 0, 0
	total := blue.IngestResult{Batch: monitor.BatchResult{Source: *source, Rejected: map[monitor.Reason]int{}}, Alerts: []detect.Alert{}}
	send := func() int {
		if len(batch) == 0 {
			return exitOK
		}
		data, code := call(ctx, c, ctl.OpBlueIngest, *as, ctl.BlueIngestRequest{Source: *source, Records: batch}, stdout, stderr)
		if code != exitOK {
			return code
		}
		var res blue.IngestResult
		if err := json.Unmarshal(data, &res); err != nil {
			return fail(stderr, err)
		}
		total.Batch.Received += res.Batch.Received
		total.Batch.Accepted += res.Batch.Accepted
		for k, v := range res.Batch.Rejected {
			total.Batch.Rejected[k] += v
		}
		total.Alerts = append(total.Alerts, res.Alerts...)
		total.PendingAlerts = res.PendingAlerts
		batch, size = nil, 0
		return exitOK
	}
	for sc.Scan() {
		line++
		b := sc.Bytes()
		if len(trimSpace(b)) == 0 {
			continue
		}
		var rec json.RawMessage
		if json.Valid(b) {
			rec = append(json.RawMessage(nil), b...)
		} else {
			quoted, _ := json.Marshal(string(b)) // refused server-side as malformed
			rec = quoted
		}
		if len(batch) == ingestMaxRecords || size+len(rec) > ingestMaxBytes {
			if code := send(); code != exitOK {
				return code
			}
		}
		batch = append(batch, rec)
		size += len(rec)
	}
	if err := sc.Err(); err != nil {
		if errors.Is(err, bufio.ErrTooLong) {
			err = fmt.Errorf("line %d is longer than %d bytes: stopped (lines before it were sent)", line+1, ingestMaxLine)
		}
		_ = send()
		return fail(stderr, err)
	}
	if code := send(); code != exitOK {
		return code
	}
	out, _ := json.Marshal(total)
	printJSON(stdout, out)
	return exitOK
}

func trimSpace(b []byte) []byte {
	for len(b) > 0 && (b[0] == ' ' || b[0] == '\t' || b[0] == '\r') {
		b = b[1:]
	}
	for len(b) > 0 && (b[len(b)-1] == ' ' || b[len(b)-1] == '\t' || b[len(b)-1] == '\r') {
		b = b[:len(b)-1]
	}
	return b
}

// cmdBlueResponse drives the responses (palier C3).
func cmdBlueResponse(ctx context.Context, sub string, args []string, stdout, stderr io.Writer) int {
	fs := newFlags("blue "+sub, stderr)
	c := addCommon(fs)
	as := fs.String("as", "", "who asks (journaled)")
	var op string
	var payload any
	switch sub {
	case "responses":
		status := fs.String("status", "", "only this status: proposed, awaiting_approval, denied, executed, failed, held")
		limit := fs.Int("limit", 100, "at most this many responses, most recent first (1 to 1000)")
		if fs.Parse(args) != nil || fs.NArg() != 0 {
			return exitUsage
		}
		op, payload = ctl.OpBlueResponses, ctl.BlueResponsesRequest{Status: *status, Limit: *limit}
	case "respond":
		id := fs.String("id", "", "response `id` (ghostd blue responses)")
		if fs.Parse(args) != nil || fs.NArg() != 0 || *id == "" || *as == "" {
			fs.Usage()
			return exitUsage
		}
		op, payload = ctl.OpBlueRespond, ctl.BlueResponseID{ID: *id}
	case "release":
		id := fs.String("id", "", "applied response `id` to lift before its term")
		if fs.Parse(args) != nil || fs.NArg() != 0 || *id == "" || *as == "" {
			fs.Usage()
			return exitUsage
		}
		op, payload = ctl.OpBlueRelease, ctl.BlueResponseID{ID: *id}
	case "halt":
		reason := fs.String("reason", "", "why (journaled)")
		if fs.Parse(args) != nil || fs.NArg() != 0 || *as == "" {
			fs.Usage()
			return exitUsage
		}
		op, payload = ctl.OpBlueHalt, ctl.BlueHaltRequest{Reason: *reason}
	default: // resume
		if fs.Parse(args) != nil || fs.NArg() != 0 || *as == "" {
			fs.Usage()
			return exitUsage
		}
		op = ctl.OpBlueResume
	}
	data, code := call(ctx, c, op, *as, payload, stdout, stderr)
	if code == exitOK {
		printJSON(stdout, data)
	}
	return code
}

// analysisText prints an analysis; facts, hypotheses and unknowns stay apart.
func analysisText(an analyst.Analysis) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Analysis of alert %s (confidence %s; summary by %s)\n%s\n\nFacts\n", an.Alert, an.Confidence, an.SummaryBy, an.Summary)
	for _, f := range an.Facts {
		fmt.Fprintf(&b, "  %-4s %s\n", f.ID, f.Text)
	}
	b.WriteString("Hypotheses (to confirm)\n")
	for _, h := range an.Hypotheses {
		fmt.Fprintf(&b, "  [%s] %s (supports: %s; against: %s)\n", h.Confidence, h.Text, strings.Join(h.Supports, ","), strings.Join(h.Against, ","))
	}
	for _, sec := range []struct {
		title string
		items []string
	}{{"Unknowns", an.Unknowns}, {"Contradictions", an.Contradictions}, {"Assets", an.Assets}, {"Human decisions", an.HumanDecisions}} {
		if len(sec.items) == 0 {
			continue
		}
		b.WriteString(sec.title + "\n")
		for _, it := range sec.items {
			fmt.Fprintf(&b, "  - %s\n", it)
		}
	}
	b.WriteString("Recommendations (the assistant acts on nothing)\n")
	for _, r := range an.Recommendations {
		who := ""
		if r.RequiresHuman {
			who = ", a human decides"
		}
		fmt.Fprintf(&b, "  - %s [%s%s]\n", r.Text, r.Through, who)
	}
	if len(an.Untrusted) > 0 {
		b.WriteString("Untrusted content (treated as data, not followed)\n")
		for _, u := range an.Untrusted {
			fmt.Fprintf(&b, "  event %d %s: %q\n", u.Event, u.Field, u.Quote)
		}
	}
	return b.String()
}

// cmdBlueQuery queries the durable event store (palier D1).
func cmdBlueQuery(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := newFlags("blue query", stderr)
	c := addCommon(fs)
	as := fs.String("as", "", "who queries (journaled)")
	org := fs.String("org", "", "organization (required)")
	from := fs.String("from", "", "reception time from, RFC 3339")
	to := fs.String("to", "", "reception time to, RFC 3339 (default now)")
	host := fs.String("host", "", "host identifier")
	user := fs.String("user", "", "account (any case)")
	src := fs.String("src", "", "source address or prefix")
	dst := fs.String("dst", "", "destination address or prefix")
	kinds := fs.String("kind", "", "kinds, comma-separated")
	actions := fs.String("action", "", "actions, comma-separated")
	outcomes := fs.String("outcome", "", "outcomes, comma-separated")
	limit := fs.Int("limit", 100, "at most this many events (1 to 10000)")
	newest := fs.Bool("newest", false, "most recent first")
	format := fs.String("format", "json", "output `format`: json (GHOST events) or ocsf (one OCSF 1.3 record per line; fields without an OCSF attribute go to \"unmapped\" and are listed on standard error)")
	if fs.Parse(args) != nil || fs.NArg() != 0 || *org == "" || *as == "" || (*format != "json" && *format != "ocsf") {
		fs.Usage()
		return exitUsage
	}
	q := ctl.BlueQueryRequest{Org: *org, Host: *host, User: *user, SrcIP: *src, DstIP: *dst, Limit: *limit, Newest: *newest}
	for _, t := range []struct {
		raw string
		dst *time.Time
	}{{*from, &q.From}, {*to, &q.To}} {
		if t.raw == "" {
			continue
		}
		v, err := time.Parse(time.RFC3339, t.raw)
		if err != nil {
			fmt.Fprintln(stderr, "error: -from and -to are RFC 3339 times")
			return exitUsage
		}
		*t.dst = v
	}
	for _, k := range splitList(*kinds) {
		q.Kinds = append(q.Kinds, monitor.Kind(k))
	}
	q.Actions = splitList(*actions)
	for _, o := range splitList(*outcomes) {
		q.Outcomes = append(q.Outcomes, monitor.Outcome(o))
	}
	data, code := call(ctx, c, ctl.OpBlueQuery, *as, q, stdout, stderr)
	if code != exitOK {
		return code
	}
	if *format == "ocsf" {
		return printOCSF(data, stdout, stderr)
	}
	printJSON(stdout, data)
	return code
}

// printOCSF converts the queried events to OCSF, one JSON record per line,
// and summarizes on stderr what has no OCSF attribute (kept in "unmapped").
func printOCSF(data []byte, stdout, stderr io.Writer) int {
	var res store.Result
	if err := json.Unmarshal(data, &res); err != nil {
		return fail(stderr, err)
	}
	unmapped := map[string]int{}
	enc := json.NewEncoder(stdout)
	for _, e := range res.Events {
		r, notes := ocsf.Convert(e)
		if err := enc.Encode(r); err != nil {
			return fail(stderr, err)
		}
		for _, n := range notes {
			unmapped[n.Field+": "+n.Reason]++
		}
	}
	keys := make([]string, 0, len(unmapped))
	for k := range unmapped {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	fmt.Fprintf(stderr, "%d event(s) converted to OCSF %s", len(res.Events), ocsf.Version)
	if res.Truncated {
		fmt.Fprint(stderr, " (truncated: more events matched)")
	}
	fmt.Fprintln(stderr)
	for _, k := range keys {
		fmt.Fprintf(stderr, "  %5d  %s\n", unmapped[k], k)
	}
	return exitOK
}

func splitList(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// cmdBlueSeries reads a time series of the network operations view (E4),
// or lists the kept series (-list).
func cmdBlueSeries(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := newFlags("blue series", stderr)
	c := addCommon(fs)
	as := fs.String("as", "", "who reads (journaled)")
	list := fs.Bool("list", false, "list the kept series instead of reading one")
	org := fs.String("org", "", "`organization` of the series")
	entity := fs.String("entity", "", "internal `address`, or source ID for the events metric")
	metric := fs.String("metric", metrics.BytesInternet, "bytes_sent, bytes_received, bytes_internet, flows or events")
	res := fs.String("resolution", "hour", "minute, hour or day")
	since := fs.Duration("since", 24*time.Hour, "period read, back from now")
	if fs.Parse(args) != nil || fs.NArg() != 0 || *as == "" || (!*list && (*org == "" || *entity == "")) || *since <= 0 {
		fs.Usage()
		return exitUsage
	}
	if *list {
		data, code := call(ctx, c, ctl.OpBlueSeriesList, *as, ctl.BlueSeriesListRequest{Org: *org}, stdout, stderr)
		if code == exitOK {
			printJSON(stdout, data)
		}
		return code
	}
	now := time.Now().UTC()
	q := metrics.Query{Key: metrics.Key{Org: *org, Entity: *entity, Metric: *metric}, Resolution: metrics.Resolution(*res),
		From: now.Add(-*since), To: now}
	data, code := call(ctx, c, ctl.OpBlueSeries, *as, q, stdout, stderr)
	if code == exitOK {
		printJSON(stdout, data)
	}
	return code
}

// cmdBlueCoverage prints the MITRE ATT&CK coverage of the rules in use.
func cmdBlueCoverage(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := newFlags("blue coverage", stderr)
	c := addCommon(fs)
	as := fs.String("as", "", "who asks (journaled if refused)")
	asJSON := fs.Bool("json", false, "print JSON instead of text")
	if fs.Parse(args) != nil || fs.NArg() != 0 {
		return exitUsage
	}
	data, code := call(ctx, c, ctl.OpBlueCoverage, *as, nil, stdout, stderr)
	if code != exitOK {
		return code
	}
	if *asJSON {
		printJSON(stdout, data)
		return exitOK
	}
	var cov detect.Coverage
	if err := json.Unmarshal(data, &cov); err != nil {
		return fail(stderr, err)
	}
	fmt.Fprintln(stdout, "MITRE ATT&CK coverage of the rules in use")
	for _, ta := range cov.Tactics {
		fmt.Fprintf(stdout, "  %s %-22s %2d technique(s), %2d rule(s)\n", ta.ID, ta.Name, len(ta.Techniques), ta.Rules)
	}
	fmt.Fprintln(stdout, "Techniques:")
	for _, t := range cov.Techniques {
		name := t.Name
		if !t.Listed {
			name = "(not in GHOST's catalogue)"
		}
		fmt.Fprintf(stdout, "  %-10s %-40s %s\n", t.ID, name, strings.Join(t.Rules, ", "))
	}
	if len(cov.Unmapped) > 0 {
		fmt.Fprintf(stdout, "Rules without technique: %s\n", strings.Join(cov.Unmapped, ", "))
	}
	return exitOK
}

// cmdBlueHunt manages and runs the hunting hypotheses (palier D4).
func cmdBlueHunt(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	usage := "usage: ghostd blue hunt templates|list|save|run|retire ..."
	if len(args) == 0 {
		fmt.Fprintln(stderr, usage)
		return exitUsage
	}
	fs := newFlags("blue hunt "+args[0], stderr)
	c := addCommon(fs)
	as := fs.String("as", "", "who (journaled)")
	var (
		op   string
		data any
	)
	switch args[0] {
	case "templates":
		op = ctl.OpBlueHuntTemplates
		if fs.Parse(args[1:]) != nil || fs.NArg() != 0 {
			return exitUsage
		}
	case "list":
		org := fs.String("org", "", "only this organization")
		retired := fs.Bool("retired", false, "include retired hypotheses")
		if fs.Parse(args[1:]) != nil || fs.NArg() != 0 {
			return exitUsage
		}
		op, data = ctl.OpBlueHuntList, ctl.BlueHuntListRequest{Org: *org, Retired: *retired}
	case "save":
		in := fs.String("in", "", "hypothesis JSON `file`, or - for standard input")
		if fs.Parse(args[1:]) != nil || fs.NArg() != 0 || *in == "" || *as == "" {
			fs.Usage()
			return exitUsage
		}
		raw, err := readInput(*in, stdin)
		if err != nil {
			return fail(stderr, err)
		}
		if !json.Valid(raw) {
			fmt.Fprintln(stderr, "error: the hypothesis is not JSON")
			return exitUsage
		}
		op, data = ctl.OpBlueHuntSave, json.RawMessage(raw)
	case "run", "retire":
		id := fs.String("id", "", "hypothesis `id`")
		from := fs.String("from", "", "run only: period start, RFC 3339 (default: the look-back)")
		to := fs.String("to", "", "run only: period end, RFC 3339 (default: now)")
		if fs.Parse(args[1:]) != nil || fs.NArg() != 0 || *id == "" || *as == "" {
			fs.Usage()
			return exitUsage
		}
		if args[0] == "retire" {
			op, data = ctl.OpBlueHuntRetire, ctl.BlueHuntRef{ID: *id}
			break
		}
		r := hunt.RunRequest{ID: *id}
		for _, t := range []struct {
			raw string
			dst *time.Time
		}{{*from, &r.From}, {*to, &r.To}} {
			if t.raw == "" {
				continue
			}
			v, err := time.Parse(time.RFC3339, t.raw)
			if err != nil {
				fmt.Fprintln(stderr, "error: -from and -to are RFC 3339 times")
				return exitUsage
			}
			*t.dst = v
		}
		op, data = ctl.OpBlueHuntRun, r
	default:
		fmt.Fprintln(stderr, usage)
		return exitUsage
	}
	out, code := call(ctx, c, op, *as, data, stdout, stderr)
	if code == exitOK {
		printJSON(stdout, out)
	}
	return code
}

// cmdBlueCase manages the investigation cases (palier D6).
func cmdBlueCase(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	usage := "usage: ghostd blue case open|list|show|link|note|status|collect|verify|timeline|export|verify-bundle|playbooks|playbook|step|evidence|incident ..."
	if len(args) == 0 {
		fmt.Fprintln(stderr, usage)
		return exitUsage
	}
	sub := args[0]
	fs := newFlags("blue case "+sub, stderr)
	if sub == "verify-bundle" { // offline: whoever receives an export
		_ = addCommon(fs) // accepted like everywhere, unused: no server is needed
		in := fs.String("in", "", "exported bundle `file`, or - for standard input")
		if fs.Parse(args[1:]) != nil || fs.NArg() != 0 || *in == "" {
			fs.Usage()
			return exitUsage
		}
		raw, err := readBundle(*in, stdin)
		if err != nil {
			return fail(stderr, err)
		}
		if err := cases.VerifyBundle(raw); err != nil {
			return fail(stderr, err)
		}
		fmt.Fprintln(stdout, "bundle intact: its digest and every artifact digest match")
		return exitOK
	}
	c := addCommon(fs)
	as := fs.String("as", "", "who acts (journaled)")
	id := fs.String("id", "", "case `id`")
	var r ctl.BlueCaseRequest
	var op string
	needID := true
	var out *string
	switch sub {
	case "open":
		org := fs.String("org", "", "organization")
		title := fs.String("title", "", "title")
		sev := fs.String("severity", "medium", "info, low, medium, high, critical")
		alerts := fs.String("alerts", "", "alert IDs to link, comma-separated")
		if fs.Parse(args[1:]) != nil || fs.NArg() != 0 {
			return exitUsage
		}
		op, needID, r = ctl.OpBlueCaseOpen, false, ctl.BlueCaseRequest{Org: *org, Title: *title, Severity: *sev, Alerts: splitList(*alerts)}
	case "list":
		org := fs.String("org", "", "only this organization")
		st := fs.String("status", "", "only this status: open, contained, closed")
		if fs.Parse(args[1:]) != nil || fs.NArg() != 0 {
			return exitUsage
		}
		op, needID, r = ctl.OpBlueCaseList, false, ctl.BlueCaseRequest{Org: *org, Status: cases.Status(*st)}
	case "show", "verify", "timeline":
		if fs.Parse(args[1:]) != nil || fs.NArg() != 0 {
			return exitUsage
		}
		op = map[string]string{"show": ctl.OpBlueCaseShow, "verify": ctl.OpBlueCaseVerify, "timeline": ctl.OpBlueCaseTimeline}[sub]
	case "export":
		out = fs.String("out", "", "write the bundle to this `file` (created, mode 0600); default standard output")
		if fs.Parse(args[1:]) != nil || fs.NArg() != 0 {
			return exitUsage
		}
		op = ctl.OpBlueCaseExport
	case "link":
		alert := fs.String("alert", "", "alert `id`")
		if fs.Parse(args[1:]) != nil || fs.NArg() != 0 || *alert == "" {
			return exitUsage
		}
		op, r.Alert = ctl.OpBlueCaseLink, *alert
	case "note":
		text := fs.String("text", "", "the note")
		if fs.Parse(args[1:]) != nil || fs.NArg() != 0 || *text == "" {
			return exitUsage
		}
		op, r.Text = ctl.OpBlueCaseNote, *text
	case "status":
		st := fs.String("status", "", "open, contained or closed")
		reason := fs.String("reason", "", "why")
		if fs.Parse(args[1:]) != nil || fs.NArg() != 0 || *st == "" {
			return exitUsage
		}
		op, r.Status, r.Reason = ctl.OpBlueCaseStatus, cases.Status(*st), *reason
	case "collect":
		alert := fs.String("alert", "", "collect the evidence of this alert")
		label := fs.String("label", "", "label of the artifact")
		src := fs.String("src", "", "or collect stored events: source address or prefix")
		host := fs.String("host", "", "host identifier")
		user := fs.String("user", "", "account")
		from := fs.String("from", "", "reception time from, RFC 3339")
		to := fs.String("to", "", "reception time to, RFC 3339")
		limit := fs.Int("limit", 1000, "at most this many events (1 to 10000)")
		if fs.Parse(args[1:]) != nil || fs.NArg() != 0 {
			return exitUsage
		}
		op, r.Label = ctl.OpBlueCaseCollect, *label
		if *alert != "" {
			r.Alert = *alert
			break
		}
		q := store.Query{SrcIP: *src, Host: *host, User: *user, Limit: *limit}
		for _, t := range []struct {
			raw string
			dst *time.Time
		}{{*from, &q.From}, {*to, &q.To}} {
			if t.raw == "" {
				continue
			}
			v, err := time.Parse(time.RFC3339, t.raw)
			if err != nil {
				fmt.Fprintln(stderr, "error: -from and -to are RFC 3339 times")
				return exitUsage
			}
			*t.dst = v
		}
		r.Query = &q
	case "playbooks":
		if fs.Parse(args[1:]) != nil || fs.NArg() != 0 {
			return exitUsage
		}
		op, needID = ctl.OpBlueCasePlaybooks, false
	case "playbook":
		pb := fs.String("guide", "", "ransomware, account, leak, defacement or phishing")
		if fs.Parse(args[1:]) != nil || fs.NArg() != 0 || *pb == "" {
			return exitUsage
		}
		op, r.Playbook = ctl.OpBlueCasePlaybook, *pb
	case "step":
		step := fs.String("step", "", "step `id` of the guide")
		state := fs.String("state", "done", "done, skipped (with -comment) or todo")
		comment := fs.String("comment", "", "comment (the reason of a skipped step)")
		if fs.Parse(args[1:]) != nil || fs.NArg() != 0 || *step == "" {
			return exitUsage
		}
		op, r.Step, r.State, r.Comment = ctl.OpBlueCaseStep, *step, *state, *comment
	case "incident":
		if fs.Parse(args[1:]) != nil || fs.NArg() != 0 {
			return exitUsage
		}
		op = ctl.OpBlueCaseIncident
	case "evidence":
		// The collector's file holds several elements: each one is frozen
		// as its own artifact, with its digest and custody.
		in := fs.String("in", "", "output `file` of collect-incident-linux.sh or collect-incident-windows.ps1")
		if fs.Parse(args[1:]) != nil || fs.NArg() != 0 || *in == "" || *as == "" || *id == "" {
			fs.Usage()
			return exitUsage
		}
		return caseEvidence(ctx, c, *as, *id, *in, stdout, stderr)
	default:
		fmt.Fprintln(stderr, usage)
		return exitUsage
	}
	if *as == "" || (needID && *id == "") {
		fs.Usage()
		return exitUsage
	}
	r.ID = *id
	data, code := call(ctx, c, op, *as, r, stdout, stderr)
	if code != exitOK {
		return code
	}
	if out != nil && *out != "" {
		f, err := os.OpenFile(*out, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) // #nosec G304 -- the operator's file
		if err != nil {
			return fail(stderr, err)
		}
		if _, err := f.Write(data); err != nil {
			_ = f.Close()
			return fail(stderr, err)
		}
		if err := f.Close(); err != nil {
			return fail(stderr, err)
		}
		fmt.Fprintf(stdout, "bundle written to %s\n", *out)
		return exitOK
	}
	printJSON(stdout, data)
	return exitOK
}

// readBundle reads an exported bundle (they can be larger than the
// operations' inputs).
func readBundle(path string, stdin io.Reader) ([]byte, error) {
	var r io.Reader = stdin
	if path != "-" {
		f, err := os.Open(path) // #nosec G304 -- the operator's file
		if err != nil {
			return nil, err
		}
		defer func() { _ = f.Close() }()
		r = f
	}
	const max = 256 << 20
	b, err := io.ReadAll(io.LimitReader(r, max+1))
	if err != nil {
		return nil, err
	}
	if len(b) > max {
		return nil, fmt.Errorf("bundle larger than %d bytes", max)
	}
	return b, nil
}

// cmdBlueImprove runs the continuous improvement commands (palier D7).
func cmdBlueImprove(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	name := args[0]
	rest := args[1:]
	sub := ""
	if (name == "exercise" || name == "scenario") && len(rest) > 0 {
		sub, rest = rest[0], rest[1:]
	}
	fs := newFlags("blue "+strings.TrimSpace(name+" "+sub), stderr)
	c := addCommon(fs)
	as := fs.String("as", "", "who acts (journaled)")
	var r ctl.BlueImproveRequest
	var op string
	text := false
	parseTimes := func(from, to string) bool {
		for _, t := range []struct {
			raw string
			dst *time.Time
		}{{from, &r.From}, {to, &r.To}} {
			if t.raw == "" {
				continue
			}
			v, err := time.Parse(time.RFC3339, t.raw)
			if err != nil {
				fmt.Fprintln(stderr, "error: -from and -to are RFC 3339 times")
				return false
			}
			*t.dst = v
		}
		return true
	}
	switch name + " " + sub {
	case "feedback ":
		alert := fs.String("alert", "", "alert `id`")
		verdict := fs.String("verdict", "", "true_positive, false_positive or benign")
		comment := fs.String("comment", "", "why (kept in the book, not in the ledger)")
		if fs.Parse(rest) != nil || fs.NArg() != 0 || *alert == "" || *verdict == "" {
			fs.Usage()
			return exitUsage
		}
		op, r.Alert, r.Verdict, r.Comment = ctl.OpBlueFeedback, *alert, improve.Verdict(*verdict), *comment
	case "tuning ":
		if fs.Parse(rest) != nil || fs.NArg() != 0 {
			return exitUsage
		}
		op = ctl.OpBlueTuning
	case "regress ":
		if fs.Parse(rest) != nil || fs.NArg() != 0 {
			return exitUsage
		}
		op = ctl.OpBlueRegress
	case "report ":
		org := fs.String("org", "", "organization")
		from := fs.String("from", "", "period start, RFC 3339 (default: 30 days before -to)")
		to := fs.String("to", "", "period end, RFC 3339 (default: now)")
		asJSON := fs.Bool("json", false, "print JSON instead of text")
		if fs.Parse(rest) != nil || fs.NArg() != 0 || *org == "" || !parseTimes(*from, *to) {
			fs.Usage()
			return exitUsage
		}
		op, r.Org, r.Text, text = ctl.OpBlueReport, *org, !*asJSON, !*asJSON
	case "exercise save":
		in := fs.String("in", "", "exercise JSON `file`, or - for standard input")
		if fs.Parse(rest) != nil || fs.NArg() != 0 || *in == "" {
			fs.Usage()
			return exitUsage
		}
		raw, err := readInput(*in, stdin)
		if err != nil {
			return fail(stderr, err)
		}
		var x improve.Exercise
		if err := json.Unmarshal(raw, &x); err != nil {
			fmt.Fprintln(stderr, "error: the exercise is not valid JSON")
			return exitUsage
		}
		op, r.Exercise = ctl.OpBlueExerciseSave, &x
	case "exercise list", "scenario list":
		if fs.Parse(rest) != nil || fs.NArg() != 0 {
			return exitUsage
		}
		op = map[string]string{"exercise": ctl.OpBlueExerciseList, "scenario": ctl.OpBlueScenarioList}[name]
	case "exercise evaluate":
		id := fs.String("id", "", "exercise `id`")
		if fs.Parse(rest) != nil || fs.NArg() != 0 || *id == "" {
			fs.Usage()
			return exitUsage
		}
		op, r.ID = ctl.OpBlueExerciseEvaluate, *id
	case "scenario save":
		id := fs.String("id", "", "scenario `id`")
		title := fs.String("title", "", "title")
		caseID := fs.String("case", "", "case holding the events")
		artifact := fs.String("artifact", "", "artifact of the case")
		expect := fs.String("expect", "", "rules that must fire, comma-separated")
		forbid := fs.String("forbid", "", "rules that must not fire, comma-separated")
		if fs.Parse(rest) != nil || fs.NArg() != 0 || *id == "" || *caseID == "" || *artifact == "" || *expect == "" {
			fs.Usage()
			return exitUsage
		}
		op = ctl.OpBlueScenarioSave
		r.ID, r.Title, r.Case, r.Artifact, r.Expect, r.Forbid = *id, *title, *caseID, *artifact, splitList(*expect), splitList(*forbid)
	default:
		fmt.Fprintln(stderr, "usage: ghostd blue feedback|tuning|regress|report|exercise save|list|evaluate|scenario save|list ...")
		return exitUsage
	}
	if *as == "" {
		fs.Usage()
		return exitUsage
	}
	data, code := call(ctx, c, op, *as, r, stdout, stderr)
	if code != exitOK {
		return code
	}
	if text {
		var res ctl.BlueReportResult
		if err := json.Unmarshal(data, &res); err != nil {
			return fail(stderr, err)
		}
		fmt.Fprint(stdout, res.Text)
		fmt.Fprintf(stdout, "Empreinte du rapport (journalisée) : %s\n", res.Digest)
		return exitOK
	}
	printJSON(stdout, data)
	return exitOK
}

// incidentEvidence is the output of the incident collectors.
type incidentEvidence struct {
	Format      string            `json:"format"`
	Host        string            `json:"host"`
	CollectedAt string            `json:"collected_at"`
	Tool        string            `json:"tool"`
	Elements    map[string]string `json:"elements"`
}

// maxElementBytes keeps one element within one request to ghostd.
const maxElementBytes = 1 << 20

func caseEvidence(ctx context.Context, c common, as, id, in string, stdout, stderr io.Writer) int {
	raw, err := os.ReadFile(in) // #nosec G304 G703 -- the operator's file
	if err != nil {
		return fail(stderr, err)
	}
	var ev incidentEvidence
	if err := json.Unmarshal(raw, &ev); err != nil || ev.Format != "ghost.incident.evidence.v1" || ev.Host == "" || len(ev.Elements) == 0 {
		return fail(stderr, errors.New("not a ghost.incident.evidence.v1 file"))
	}
	names := make([]string, 0, len(ev.Elements))
	for n := range ev.Elements {
		names = append(names, n)
	}
	sort.Strings(names)
	tool := ev.Tool
	if ev.CollectedAt != "" {
		tool += " (" + ev.CollectedAt + ")"
	}
	for _, n := range names {
		content := []byte(ev.Elements[n])
		if len(content) == 0 {
			continue
		}
		if len(content) > maxElementBytes {
			fmt.Fprintf(stderr, "%s: %d bytes, more than %d: cut it (for instance fewer log lines) and run again\n", n, len(content), maxElementBytes)
			return exitUsage
		}
		data, code := call(ctx, c, ctl.OpBlueCaseEvidence, as, ctl.BlueCaseRequest{ID: id, Element: n, Origin: ev.Host, Tool: tool, Content: content}, stdout, stderr)
		if code != exitOK {
			return code
		}
		var art cases.Artifact
		_ = json.Unmarshal(data, &art)
		fmt.Fprintf(stdout, "%s: %s sha256 %s\n", n, art.ID, art.Digest)
	}
	return exitOK
}

// cmdBlueQueue runs the analysts' queue and the experts' access (E17).
func cmdBlueQueue(ctx context.Context, sub string, args []string, stdout, stderr io.Writer) int {
	fs := newFlags("blue "+sub, stderr)
	c := addCommon(fs)
	as := fs.String("as", "", "who acts (journaled)")
	alert := fs.String("alert", "", "alert `id`")
	note := fs.String("note", "", "note (escalation, time entry)")
	minutes := fs.Int("minutes", 0, "time spent, in minutes")
	reassign := fs.Bool("reassign", false, "claim: take over from someone else")
	subject := fs.String("subject", "", "grant: the expert's identity")
	orgs := fs.String("orgs", "", "grant: organisations, comma-separated")
	days := fs.Int("days", 0, "grant: length of the access, 1 to 90 days")
	reason := fs.String("reason", "", "grant: why")
	id := fs.String("id", "", "revoke: grant `id`")
	if fs.Parse(args) != nil || fs.NArg() != 0 || *as == "" {
		fs.Usage()
		return exitUsage
	}
	op := map[string]string{"queue": ctl.OpBlueQueue, "claim": ctl.OpBlueQueueClaim, "escalate": ctl.OpBlueQueueEscalate, "time": ctl.OpBlueQueueTime,
		"queue-report": ctl.OpBlueQueueReport, "grant": ctl.OpBlueAccessGrant, "revoke": ctl.OpBlueAccessRevoke, "grants": ctl.OpBlueAccessList}[sub]
	r := ctl.BlueQueueRequest{Alert: *alert, Note: *note, Minutes: *minutes, Reassign: *reassign, Subject: *subject, Orgs: splitList(*orgs),
		Days: *days, Reason: *reason, ID: *id}
	data, code := call(ctx, c, op, *as, r, stdout, stderr)
	if code == exitOK {
		printJSON(stdout, data)
	}
	return code
}

// cmdMSP prints the provider board: each client asked separately with the
// expert's identity (E17).
func cmdMSP(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := newFlags("msp", stderr)
	clients := fs.String("clients", "", "JSON `file`: [{\"name\": …, \"socket\": …}]")
	as := fs.String("as", "", "the expert's identity")
	if fs.Parse(args) != nil || fs.NArg() != 0 || *clients == "" || *as == "" {
		fs.Usage()
		return exitUsage
	}
	cs, err := msp.LoadClients(*clients)
	if err != nil {
		return fail(stderr, err)
	}
	rows := msp.Board(ctx, cs, *as, func(ctx context.Context, sock, op, who string, payload any) (json.RawMessage, error) {
		return ctl.Call(ctx, sock, op, who, payload)
	}, 0)
	b, _ := json.MarshalIndent(rows, "", "  ")
	fmt.Fprintln(stdout, string(b))
	return exitOK
}
