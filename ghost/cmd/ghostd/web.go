// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package main

import (
	"context"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/metrics"
	"github.com/SamGhosted/SENTINEL/ghost/internal/catalog"
	"github.com/SamGhosted/SENTINEL/ghost/internal/ctl"
	"github.com/SamGhosted/SENTINEL/ghost/internal/finding"
	"github.com/SamGhosted/SENTINEL/ghost/internal/netmap"
	"github.com/SamGhosted/SENTINEL/ghost/internal/report"
)

//go:embed web/index.html web/app.js web/style.css
var webAssets embed.FS

const (
	defaultWebAddr   = "127.0.0.1:8765"
	webCallTimeout   = 20 * time.Second
	webMaxInflight   = 8
	webMaxReportFile = 8 << 20
	webMaxAlerts     = 1000

	// webAssessRoute is the one write action the console ever offers.
	webAssessRoute   = "/api/assess/run"
	webAssessTimeout = 5 * time.Minute // a network sweep, bounded generously
	webAssessMaxBody = 4 << 10
)

// daemonCall is how the console talks to the GHOST daemon: one operation,
// one answer. In production it is ctl.Call over the Unix socket; tests
// substitute a fake.
type daemonCall func(ctx context.Context, op, as string, payload any) (json.RawMessage, error)

// webConfig is everything the read-only console needs, plus the guarded
// assess action when the operator explicitly turned it on.
type webConfig struct {
	call       daemonCall
	as         string // declared identity for the read operations that take one
	reportPath string // optional findings set (json) rendered as a report
	netmapPath string // optional network map (ghost.netmap.v1) shown read-only

	// allowAssess turns on the one write action the console ever offers:
	// POST /api/assess/run. Off by default (the console stays read-only); the
	// operator must pass -allow-assess at "ghostd web" startup, and every
	// request still needs an explicit confirmation (see cmdAssessRun).
	allowAssess bool
	// assessDataDir holds the run's own mandate, key and ledger, separate
	// from whatever "ghostd serve" is journaling: the two must never share a
	// data directory (concurrent writers to the same ledger). Journaled the
	// same way as "ghostd assess" on the CLI, and verifiable the same way
	// ("ghostd verify -data DIR" or ghost-verify).
	assessDataDir string
}

// checkLoopbackAddr refuses any listen address that is not a loopback one.
// The console exposes the daemon's state and must never be reachable from the
// network; there is deliberately no override flag.
func checkLoopbackAddr(addr string) error {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("invalid -addr %q: %w", addr, err)
	}
	if n, err := strconv.Atoi(port); err != nil || n < 0 || n > 65535 {
		return fmt.Errorf("invalid port in -addr %q", addr)
	}
	if host == "localhost" {
		return nil
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return fmt.Errorf("refusing to listen on %q: the console only listens on the loopback interface (127.0.0.1, ::1 or localhost)", addr)
	}
	return nil
}

// loopbackHost reports whether a Host header names this machine. Checking it
// defeats DNS-rebinding: a page on another origin cannot reach the console
// through a name that resolves to 127.0.0.1.
func loopbackHost(h string) bool {
	host := h
	if hh, _, err := net.SplitHostPort(h); err == nil {
		host = hh
	}
	host = strings.Trim(host, "[]")
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

const webCSP = "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; " +
	"base-uri 'none'; form-action 'none'; frame-ancestors 'none'"

// newWebHandler builds the read-only console: static pages plus a few GET
// JSON routes that relay to the daemon. No route changes anything.
func newWebHandler(cfg webConfig) http.Handler {
	sub, err := fs.Sub(webAssets, "web")
	if err != nil { // embedded tree, cannot happen
		panic(err)
	}
	static := http.FileServerFS(sub)
	inflight := make(chan struct{}, webMaxInflight)
	mux := http.NewServeMux()

	relay := func(op string, payload func(*http.Request) (any, error)) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			var p any
			if payload != nil {
				var err error
				if p, err = payload(r); err != nil {
					writeJSONError(w, http.StatusBadRequest, err.Error())
					return
				}
			}
			select {
			case inflight <- struct{}{}:
				defer func() { <-inflight }()
			default:
				writeJSONError(w, http.StatusServiceUnavailable, "too many requests in progress")
				return
			}
			ctx, cancel := context.WithTimeout(r.Context(), webCallTimeout)
			defer cancel()
			data, err := cfg.call(ctx, op, cfg.as, p)
			if err != nil {
				code := http.StatusBadGateway
				var re *ctl.RemoteError
				if errors.As(err, &re) {
					code = http.StatusForbidden // the daemon refused: shown, never worked around
				}
				writeJSONError(w, code, err.Error())
				return
			}
			writeJSON(w, http.StatusOK, data)
		}
	}

	mux.HandleFunc("/api/info", func(w http.ResponseWriter, r *http.Request) {
		mode := "read-only"
		if cfg.allowAssess {
			mode = "read-only + guarded assess action"
		}
		b, _ := json.Marshal(map[string]any{
			"mode": mode, "as": cfg.as, "report_available": cfg.reportPath != "", "netmap_available": cfg.netmapPath != "", "assess_available": cfg.allowAssess,
		})
		writeJSON(w, http.StatusOK, b)
	})
	mux.HandleFunc("/api/engines", relay(ctl.OpEngines, nil))
	mux.HandleFunc("/api/modules", relay(ctl.OpModules, nil))
	mux.HandleFunc("/api/mandates", relay(ctl.OpMandateList, nil))
	mux.HandleFunc("/api/verify", relay(ctl.OpVerify, nil))
	mux.HandleFunc("/api/blue/status", relay(ctl.OpBlueStatus, nil))
	mux.HandleFunc("/api/blue/health", relay(ctl.OpBlueHealth, nil))
	mux.HandleFunc("/api/blue/sources/health", relay(ctl.OpBlueSourcesHealth, nil))
	mux.HandleFunc("/api/blue/series/list", relay(ctl.OpBlueSeriesList, func(r *http.Request) (any, error) {
		return ctl.BlueSeriesListRequest{Org: r.URL.Query().Get("org")}, nil
	}))
	mux.HandleFunc("/api/blue/series", relay(ctl.OpBlueSeries, func(r *http.Request) (any, error) {
		v := r.URL.Query()
		since, err := time.ParseDuration(v.Get("since"))
		if v.Get("since") == "" {
			since, err = 24*time.Hour, nil
		}
		if err != nil || since <= 0 || since > 400*24*time.Hour {
			return nil, errors.New("since: a duration such as 24h")
		}
		now := time.Now().UTC()
		return metrics.Query{Key: metrics.Key{Org: v.Get("org"), Entity: v.Get("entity"), Metric: v.Get("metric")},
			Resolution: metrics.Resolution(v.Get("resolution")), From: now.Add(-since), To: now}, nil
	}))
	mux.HandleFunc("/api/blue/alerts", relay(ctl.OpBlueAlerts, func(r *http.Request) (any, error) {
		req := ctl.BlueAlertsRequest{Limit: 100}
		if m := r.URL.Query().Get("min"); m != "" {
			switch m {
			case "info", "low", "medium", "high", "critical":
				req.MinSeverity = m
			default:
				return nil, errors.New("min: info, low, medium, high or critical")
			}
		}
		if l := r.URL.Query().Get("limit"); l != "" {
			n, err := strconv.Atoi(l)
			if err != nil || n < 1 || n > webMaxAlerts {
				return nil, fmt.Errorf("limit: 1 to %d", webMaxAlerts)
			}
			req.Limit = n
		}
		return req, nil
	}))
	mux.HandleFunc("/api/coverage", func(w http.ResponseWriter, r *http.Request) {
		b, err := catalog.Coverage(catalog.Catalog()).Marshal()
		if err != nil {
			writeJSONError(w, http.StatusInternalServerError, "coverage unavailable")
			return
		}
		writeJSON(w, http.StatusOK, b)
	})
	mux.HandleFunc("/api/report", func(w http.ResponseWriter, r *http.Request) { serveReport(w, cfg, false) })
	mux.HandleFunc("/api/report.md", func(w http.ResponseWriter, r *http.Request) { serveReport(w, cfg, true) })
	mux.HandleFunc("/api/netmap", func(w http.ResponseWriter, r *http.Request) { serveNetmap(w, cfg) })
	if cfg.allowAssess {
		// One assess run at a time: a network sweep is not free, and nothing
		// here should let a page queue up several at once.
		assessGate := make(chan struct{}, 1)
		mux.HandleFunc(webAssessRoute, func(w http.ResponseWriter, r *http.Request) {
			webAssessRun(w, r, cfg, assessGate)
		})
	}
	mux.Handle("/", static)

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", webCSP)
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cache-Control", "no-store")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		if !loopbackHost(r.Host) {
			http.Error(w, "forbidden host", http.StatusForbidden)
			return
		}
		// The one exception to "read-only": a POST to the guarded assess
		// route, and only when the operator turned it on at startup.
		if cfg.allowAssess && r.URL.Path == webAssessRoute && r.Method == http.MethodPost {
			mux.ServeHTTP(w, r)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			h.Set("Allow", "GET, HEAD")
			http.Error(w, "read-only console", http.StatusMethodNotAllowed)
			return
		}
		mux.ServeHTTP(w, r)
	})
}

// webAssessRequest is the POST body of the one guarded write action the
// console offers. Confirm must be explicitly true: there is no default
// ownership assumption, on the web any more than on the CLI ("ghostd assess
// -i-own-this-network").
type webAssessRequest struct {
	Operator string `json:"operator"`
	Confirm  bool   `json:"confirm"`
	Range    string `json:"range,omitempty"` // CIDR; default: this machine's own private networks
	Ports    string `json:"ports,omitempty"` // comma-separated; default: assessPorts
}

// webAssessRun drives one assess run from the console: it needs an explicit
// confirmation and an operator name in the body (never assumed), accepts
// Content-Type: application/json only (a cross-origin page cannot set that
// header on a simple request without a CORS preflight, which this server
// never answers for with an Access-Control-Allow-Origin header — so a page
// on another origin cannot trigger this route even while the console
// listens on loopback), runs at most one sweep at a time, and journals the
// run under its own data directory, separate from "ghostd serve"'s ledger.
// No CVE data set, no engine-isolation choice and no destructive engine are
// reachable from here: exactly what "ghostd assess" does by default, minus
// the two flags that take a local file path or change isolation.
func webAssessRun(w http.ResponseWriter, r *http.Request, cfg webConfig, gate chan struct{}) {
	if ct := r.Header.Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		writeJSONError(w, http.StatusUnsupportedMediaType, "Content-Type must be application/json")
		return
	}
	select {
	case gate <- struct{}{}:
		defer func() { <-gate }()
	default:
		writeJSONError(w, http.StatusServiceUnavailable, "an assessment is already running; wait for it to finish")
		return
	}
	var req webAssessRequest
	dec := json.NewDecoder(io.LimitReader(r.Body, webAssessMaxBody+1))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "malformed request: "+err.Error())
		return
	}
	req.Operator = strings.TrimSpace(req.Operator)
	if !req.Confirm || req.Operator == "" || len(req.Operator) > 100 {
		writeJSONError(w, http.StatusBadRequest, "confirm must be true and operator a short, non-empty name: this is your explicit authorization")
		return
	}
	ports, err := assessResolvePorts(req.Ports)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	prefixes, err := assessRanges(req.Range)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	chunks, err := assessChunks(prefixes, len(ports))
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	iso, err := assessIsolation("auto", io.Discard) // same default as the CLI; no warning stream on the web
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), webAssessTimeout)
	defer cancel()
	now := time.Now().UTC()
	var notes []string
	res, rep, err := runAssess(ctx, assessRunOptions{
		DataDir: cfg.assessDataDir, Operator: req.Operator, Chunks: chunks, Ports: ports, Isolation: iso, Now: now,
		Note: func(format string, a ...any) { notes = append(notes, fmt.Sprintf(format, a...)) },
	})
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "assessment failed: "+err.Error())
		return
	}
	b, _ := json.Marshal(map[string]any{
		"summary":         assessSummary(res, req.Operator, now, "(not written to a file: run from the web console)"),
		"report_markdown": rep.RenderMarkdown(),
		"devices":         len(res.Devices),
		"findings":        len(res.Findings),
		"partial":         res.Partial,
		"notes":           notes,
		"data_dir":        cfg.assessDataDir,
	})
	writeJSON(w, http.StatusOK, b)
}

// serveReport renders the already exported findings set (-report FILE) with
// internal/report. The file is read at each request, bounded.
func serveReport(w http.ResponseWriter, cfg webConfig, markdown bool) {
	if cfg.reportPath == "" {
		writeJSONError(w, http.StatusNotFound, "no report: start the console with -report FINDINGS.json")
		return
	}
	f, err := os.Open(cfg.reportPath) // #nosec G304 -- operator-chosen file, read-only
	if err != nil {
		writeJSONError(w, http.StatusNotFound, "report file not readable")
		return
	}
	defer func() { _ = f.Close() }()
	raw, err := io.ReadAll(io.LimitReader(f, webMaxReportFile+1))
	if err != nil || len(raw) > webMaxReportFile {
		writeJSONError(w, http.StatusRequestEntityTooLarge, "report file unreadable or too large")
		return
	}
	var set finding.Set
	if err := json.Unmarshal(raw, &set); err != nil {
		writeJSONError(w, http.StatusUnprocessableEntity, "not a findings set (the json of \"findings export\")")
		return
	}
	cov := catalog.Coverage(catalog.Catalog())
	rep, err := report.Build(report.Options{
		Title: "GHOST report", GeneratedAt: time.Now().UTC(), Findings: set.Findings, Coverage: &cov,
	})
	if err != nil {
		writeJSONError(w, http.StatusUnprocessableEntity, "report could not be built")
		return
	}
	if markdown {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = io.WriteString(w, rep.RenderMarkdown())
		return
	}
	b, err := rep.Marshal()
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "report could not be encoded")
		return
	}
	writeJSON(w, http.StatusOK, b)
}

// serveNetmap serves the operator-provided network map (ghost.netmap.v1) as
// JSON, read-only. The file is read under a size bound, validated by decoding
// it into netmap.Map and checking its format, then re-marshalled canonically,
// so only a well-formed map is ever served.
func serveNetmap(w http.ResponseWriter, cfg webConfig) {
	if cfg.netmapPath == "" {
		writeJSONError(w, http.StatusNotFound, "no network map: start the console with -netmap MAP.json")
		return
	}
	f, err := os.Open(cfg.netmapPath) // #nosec G304 -- operator-chosen file, read-only
	if err != nil {
		writeJSONError(w, http.StatusNotFound, "network map file not readable")
		return
	}
	defer func() { _ = f.Close() }()
	raw, err := io.ReadAll(io.LimitReader(f, webMaxReportFile+1))
	if err != nil || len(raw) > webMaxReportFile {
		writeJSONError(w, http.StatusRequestEntityTooLarge, "network map file unreadable or too large")
		return
	}
	var m netmap.Map
	if err := json.Unmarshal(raw, &m); err != nil || m.Format != netmap.ReportFormat {
		writeJSONError(w, http.StatusUnprocessableEntity, "not a network map (the json of \"ghostd netmap -format json\")")
		return
	}
	b, err := m.Marshal()
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "network map could not be encoded")
		return
	}
	writeJSON(w, http.StatusOK, b)
}

func writeJSON(w http.ResponseWriter, code int, b []byte) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_, _ = w.Write(b)
}

func writeJSONError(w http.ResponseWriter, code int, msg string) {
	b, _ := json.Marshal(map[string]string{"error": msg})
	writeJSON(w, code, b)
}

// cmdWeb starts the read-only local console (docs/ghost/ESSAYER-EN-LOCAL.md).
func cmdWeb(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fl := newFlags("web", stderr)
	c := addCommon(fl)
	addr := fl.String("addr", defaultWebAddr, "listen `address` (loopback only)")
	as := fl.String("as", "console", "declared identity for the read operations that take one")
	rep := fl.String("report", "", "findings set `file` (json) to show as a report")
	netmapFile := fl.String("netmap", "", "network map `file` (json, from \"ghostd netmap -format json\") to show read-only")
	allowAssess := fl.Bool("allow-assess", false, "turn on the one write action the console offers: a guarded, confirmed \"ghostd assess\" run from the page (off by default; read-only otherwise)")
	if fl.Parse(args) != nil || fl.NArg() != 0 {
		return exitUsage
	}
	if err := checkLoopbackAddr(*addr); err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return exitUsage
	}
	sock := c.socket()
	cfg := webConfig{
		call: func(ctx context.Context, op, as string, p any) (json.RawMessage, error) {
			return ctl.Call(ctx, sock, op, as, p)
		},
		as:         *as,
		reportPath: *rep,
		netmapPath: *netmapFile,
	}
	writeTimeout := 30 * time.Second
	if *allowAssess {
		// Journaled separately from whatever "ghostd serve" is writing under
		// -data: the two must never share a data directory.
		cfg.allowAssess = true
		cfg.assessDataDir = filepath.Join(*c.data, "web-assess")
		writeTimeout = webAssessTimeout + 30*time.Second
		fmt.Fprintf(stderr, "warning: -allow-assess: the console can now run a confirmed, read-only network assessment on request (journal under %s)\n", cfg.assessDataDir)
	}
	h := newWebHandler(cfg)
	ln, err := net.Listen("tcp", *addr)
	if err != nil {
		return fail(stderr, err)
	}
	srv := &http.Server{
		Handler:           h,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      writeTimeout,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}
	fmt.Fprintf(stderr, "ghostd web: read-only console on http://%s (daemon socket %s)\n", ln.Addr(), sock)
	done := make(chan struct{})
	go func() {
		defer close(done)
		<-ctx.Done()
		shCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shCtx)
	}()
	if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return fail(stderr, err)
	}
	<-done
	fmt.Fprintln(stdout, "ghostd web: stopped")
	return exitOK
}
