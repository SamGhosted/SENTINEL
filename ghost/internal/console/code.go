// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package console

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/codeaudit"
	"github.com/SamGhosted/SENTINEL/ghost/internal/finding"
)

// Assisted code review (evolution E24): the console keeps the code audit
// reports ("ghostd codeaudit -format json"), shows each issue with its
// excerpt, execution path and correction, and records the auditor's
// decision (confirmed, false positive, accepted risk), journaled first.
// The reviewed issues feed the findings of the report.

func (s *Server) codeRoutes() {
	s.mux.HandleFunc("GET /api/code", s.need(RoleReader, s.codeGet))
	s.mux.HandleFunc("POST /api/code", s.need(RoleAnalyst, s.codeUpload))
	s.mux.HandleFunc("POST /api/code/review", s.need(RoleAnalyst, s.codeReview))
}

func (w *Workspace) codeReviews() string { return w.path("code", "reviews.json") }

func (w *Workspace) codeReports() ([]codeaudit.Report, error) {
	files, _ := filepath.Glob(w.path("code", "report-*.json"))
	sort.Strings(files)
	rv, err := codeaudit.LoadReviews(w.codeReviews())
	if err != nil {
		return nil, err
	}
	var out []codeaudit.Report
	for _, f := range files {
		b, err := os.ReadFile(f) // #nosec G304 -- file of the workspace
		if err != nil {
			continue
		}
		var r codeaudit.Report
		if json.Unmarshal(b, &r) == nil && r.Format == codeaudit.ReportFormat {
			r.Apply(rv)
			out = append(out, r)
		}
	}
	return out, nil
}

// codeSets rewrites the findings sets of the code reports (after an
// upload or a review: false positives and accepted risks leave them).
func (w *Workspace) codeSets() error {
	rs, err := w.codeReports()
	if err != nil {
		return err
	}
	for _, r := range rs {
		js, _ := json.Marshal(r)
		sum := sha256.Sum256(js)
		sha := hex.EncodeToString(sum[:])
		fs, err := codeaudit.Findings(r, sha)
		if err != nil {
			return err
		}
		set, err := finding.NewSet(finding.Source{Engine: codeaudit.Engine, Technique: codeaudit.Technique, Targets: []string{"code:" + r.Target}, Basis: sha},
			finding.Batch{Findings: fs, Complete: true})
		if err != nil {
			return err
		}
		b, err := set.Marshal()
		if err != nil {
			return err
		}
		if err := writeAtomic(w.path("sets", "code-"+fileName(r.Target)+".json"), b); err != nil {
			return err
		}
	}
	return nil
}

func (s *Server) codeGet(w http.ResponseWriter, r *http.Request) {
	rs, err := s.w.codeReports()
	if err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"reports": rs})
}

func (s *Server) codeUpload(w http.ResponseWriter, r *http.Request) {
	raw, err := io.ReadAll(io.LimitReader(r.Body, 64<<20))
	if err != nil {
		fail(w, http.StatusBadRequest, "lecture impossible")
		return
	}
	var rep codeaudit.Report
	if json.Unmarshal(raw, &rep) != nil {
		// An archive of source code: analysed here, read only.
		out, msg := s.analyseCodeArchive(r, raw)
		if msg != "" {
			fail(w, http.StatusBadRequest, msg)
			return
		}
		raw = out
		_ = json.Unmarshal(raw, &rep)
	}
	if rep.Format != codeaudit.ReportFormat || rep.Target == "" {
		fail(w, http.StatusBadRequest, "fichier non reconnu : déposez une archive de code (.zip, .tar, .tar.gz) ou un rapport d'audit de code")
		return
	}
	s.act(w, r, "code.upload", map[string]string{"target": rep.Target, "issues": itoa(len(rep.Issues))}, func() (any, error) {
		codeMu.Lock()
		defer codeMu.Unlock()
		err := writeAtomic(s.w.path("code", "report-"+fileName(rep.Target)+".json"), raw)
		if err != nil {
			return nil, err
		}
		return map[string]string{"message": itoa(len(rep.Issues)) + " constat(s) de code"}, s.w.codeSets()
	})
}

func (s *Server) codeReview(w http.ResponseWriter, r *http.Request) {
	var in struct{ ID, Status, Note string }
	if err := readJSON(r, 8192, &in); err != nil || in.ID == "" {
		fail(w, http.StatusBadRequest, "requête invalide")
		return
	}
	who := sessionOf(r).User
	journal := func(kind string, d map[string]any) error {
		m := map[string]string{}
		for k, v := range d {
			if sv, ok := v.(string); ok {
				m[k] = sv
			}
		}
		return s.w.Journal(who, kind, m)
	}
	codeMu.Lock()
	defer codeMu.Unlock()
	if err := codeaudit.SetReview(s.w.codeReviews(), journal, in.ID, in.Status, who, in.Note, time.Now()); err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := s.w.codeSets(); err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"message": "revue enregistrée"})
}

// codeMu serialises the code reports and reviews (the workspace lock is
// taken by the journal, inside a review).
var codeMu sync.Mutex

func itoa(n int) string { return strconv.Itoa(n) }

// analyseCodeArchive runs the read-only code audit on an uploaded archive and
// returns its JSON report, or a message saying why it could not.
func (s *Server) analyseCodeArchive(r *http.Request, raw []byte) ([]byte, string) {
	ext := ""
	name := strings.ToLower(r.Header.Get("X-Ghost-Filename"))
	for _, e := range []string{".tar.gz", ".tgz", ".zip", ".tar"} {
		if strings.HasSuffix(name, e) {
			ext = e
			break
		}
	}
	if ext == "" {
		return nil, "fichier non reconnu : déposez une archive de code (.zip, .tar, .tar.gz) ou un rapport d'audit de code (.json)"
	}
	if ext == ".tgz" {
		ext = ".tar.gz"
	}
	if s.cfg.Assistant.Runner == nil {
		return nil, "analyse de code indisponible sur cette console"
	}
	dir, err := os.MkdirTemp(s.w.path(), "code-upload-")
	if err != nil {
		return nil, "analyse impossible : " + err.Error()
	}
	defer os.RemoveAll(dir)
	arc := filepath.Join(dir, "sources"+ext)
	if err := os.WriteFile(arc, raw, 0o600); err != nil {
		return nil, "analyse impossible : " + err.Error()
	}
	target := strings.TrimSuffix(strings.TrimSuffix(filepath.Base(name), ext), ".tgz")
	if target == "" || !reCodeTarget.MatchString(target) {
		target = "application"
	}
	if err := s.w.Journal(sessionOf(r).User, "code.analyse", map[string]string{"target": target, "bytes": itoa(len(raw))}); err != nil {
		return nil, "journal indisponible : rien n'est analysé"
	}
	out, errb, code, err := s.cfg.Assistant.Runner.Run(r.Context(), "ghostd", []string{"codeaudit", "-archive", arc, "-target", target, "-operator", sessionOf(r).User, "-data", filepath.Join(s.w.path(), "codeaudit"), "-format", "json"}, dir)
	if err != nil || code != 0 {
		m := strings.TrimSpace(string(errb))
		if m == "" && err != nil {
			m = err.Error()
		}
		return nil, "analyse du code en échec : " + m
	}
	return out, ""
}

var reCodeTarget = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)
