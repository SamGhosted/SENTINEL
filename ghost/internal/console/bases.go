// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package console

import (
	"context"
	"embed"
	"encoding/json"
	"errors"
	"html/template"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/notify"
	"github.com/SamGhosted/SENTINEL/ghost/internal/updater"
)

// The "Bases et mises à jour" view (E21). The console reads the state the
// ghost-updater service writes in <workspace>/bases; it never downloads
// anything itself (D40). Its "update now" button leaves a request the
// service picks up.

//go:embed basesui
var basesFS embed.FS

var basesPage = template.Must(template.ParseFS(basesFS, "basesui/bases.html"))

// BasesDir is the updater's state directory inside the workspace.
func (w *Workspace) BasesDir() string { return w.path("bases") }

// PkgDBDir is where the bases are installed.
func (w *Workspace) PkgDBDir() string { return w.path("pkgdb") }

// BaseView is one base as the view shows it.
type BaseView struct {
	updater.BaseState
	AgeDays int  `json:"age_days"`
	Stale   bool `json:"stale"` // older than 7 days: a warning in every view concerned
}

// BasesView is the whole view.
type BasesView struct {
	Bases     []BaseView `json:"bases"`
	Requested time.Time  `json:"requested,omitempty"`
	Stale     []string   `json:"stale"`
	Service   string     `json:"service"` // seen (state written by the service), or absent
}

// Bases returns the view of the bases.
func (w *Workspace) Bases(now time.Time) (BasesView, error) {
	st, err := updater.ReadState(w.BasesDir())
	if err != nil {
		return BasesView{}, err
	}
	v := BasesView{Requested: st.Requested, Stale: []string{}, Bases: []BaseView{}, Service: "absent"}
	if !st.Updated.IsZero() {
		v.Service = "seen"
	}
	for _, b := range st.Bases {
		bv := BaseView{BaseState: b}
		if !b.Installed.IsZero() {
			bv.AgeDays = int(now.Sub(b.Installed).Hours() / 24)
			bv.Stale = now.Sub(b.Installed) > updater.StaleAfter
		}
		if bv.Stale || b.Version == "" {
			v.Stale = append(v.Stale, b.Base)
		}
		v.Bases = append(v.Bases, bv)
	}
	return v, nil
}

// Reassess implements updater.Reassessor: every current host export is
// assessed again against the installed bases, offline, and the hosts
// carrying one of the watched CVEs are returned.
func (w *Workspace) Reassess(_ context.Context, _ string, watch map[string]bool) ([]updater.Exposure, error) {
	files, _ := filepath.Glob(w.path("exports", "*.json"))
	w.mu.Lock()
	for _, f := range files {
		raw, err := os.ReadFile(f) // #nosec G304 -- a workspace file
		if err != nil {
			continue
		}
		if _, err := w.assessPackages(raw, strings.TrimSuffix(filepath.Base(f), ".json")); err != nil {
			w.mu.Unlock()
			return nil, err
		}
	}
	w.mu.Unlock()
	var out []updater.Exposure
	seen := map[string]bool{}
	for _, r := range w.VulnReports() {
		for _, v := range r.Vulns {
			if watch[v.ID] && !seen[r.Host+"\x00"+v.ID] {
				seen[r.Host+"\x00"+v.ID] = true
				out = append(out, updater.Exposure{Host: r.Host, CVE: v.ID})
			}
		}
	}
	return out, nil
}

func (s *Server) basesGet(w http.ResponseWriter, r *http.Request) {
	v, err := s.w.Bases(s.cfg.Now())
	if err != nil {
		fail(w, http.StatusInternalServerError, "état des bases illisible")
		return
	}
	writeJSON(w, http.StatusOK, v)
}

// basesUpdate records an "update now" request, journaled before.
func (s *Server) basesUpdate(w http.ResponseWriter, r *http.Request) {
	s.act(w, r, "bases.update-requested", map[string]string{}, func() (any, error) {
		if err := updater.Request(s.w.BasesDir(), s.cfg.Now()); err != nil {
			return nil, err
		}
		return map[string]string{"message": "demande enregistrée : le service de mise à jour la traitera à sa prochaine vérification (au plus une minute)"}, nil
	})
}

// basesHTML serves the page; its data comes from /api/bases.
func (s *Server) basesHTML(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_ = basesPage.Execute(w, map[string]string{"Org": s.w.Org})
}

func (s *Server) basesJS(w http.ResponseWriter, r *http.Request) {
	b, _ := basesFS.ReadFile("basesui/bases.js")
	w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
	_, _ = w.Write(b)
}

// reassessedFile records, per base, the install already reassessed.
const reassessedFile = "reassessed.json"

// ReassessPending reassesses the stored inventories after each install the
// updater recorded since the last call, and alerts at once when a new KEV
// entry concerns one of them. It returns the alerts raised.
func (w *Workspace) ReassessPending(ctx context.Context, alerter updater.Alerter, now time.Time) ([]updater.Alert, error) {
	st, err := updater.ReadState(w.BasesDir())
	if err != nil {
		return nil, err
	}
	done := map[string]time.Time{}
	if raw, err := os.ReadFile(w.path("bases", reassessedFile)); err == nil {
		_ = json.Unmarshal(raw, &done)
	}
	var out []updater.Alert
	changed := false
	for _, b := range st.Bases {
		if b.Installed.IsZero() || !b.Installed.After(done[b.Base]) {
			continue
		}
		watch := map[string]bool{}
		for _, id := range b.NewKEV {
			watch[id] = true
		}
		hits, err := w.Reassess(ctx, b.Base, watch)
		if err != nil {
			return out, err
		}
		if a, ok := updater.KEVAlert(b.Base, hits, now); ok {
			if alerter != nil {
				if err := alerter.Alert(ctx, a); err != nil {
					return out, err // retried at the next call: the marker is not moved
				}
			}
			out = append(out, a)
		}
		done[b.Base], changed = b.Installed, true
	}
	if changed {
		raw, _ := json.Marshal(done)
		if err := writeAtomic(w.path("bases", reassessedFile), raw); err != nil {
			return out, err
		}
	}
	return out, nil
}

// BasesAlerter journals an alert of the bases in the console ledger, then
// sends it to the notification channels (E9).
type BasesAlerter struct {
	W        *Workspace
	Channels map[string]notify.Channel
}

// Alert implements updater.Alerter. The ledger entry comes first; a
// channel that fails is reported, the others still receive it.
func (b BasesAlerter) Alert(ctx context.Context, a updater.Alert) error {
	data := map[string]string{"severity": a.Severity, "kind": a.Kind, "base": a.Base, "title": a.Title,
		"hosts": strings.Join(a.Hosts, ","), "cves": strings.Join(a.CVEs, ",")}
	if err := b.W.Journal("ghost-updater", "bases.alert", data); err != nil {
		return err
	}
	m := notify.Message{Alert: "bases-" + a.Kind + "-" + a.At.Format("20060102T150405Z"), Rule: "bases." + a.Kind, Title: a.Title,
		Severity: a.Severity, Org: b.W.Org, Count: max(1, len(a.Hosts)), FirstSeen: a.At, LastSeen: a.At,
		Explain: notify.Plain{
			What:        a.Title,
			Consequence: "Une faiblesse exploitée en ce moment par des acteurs non autorisés touche ces équipements : ils sont exposés tant que la correction n'est pas appliquée.",
			Action:      "Appliquer la mise à jour indiquée dans la vue Vulnérabilités de la console, en commençant par les équipements exposés à Internet.",
			Urgency:     "immédiatement",
		}}
	if a.Kind != "kev-new" {
		m.Explain.Consequence = "Les résultats de GHOST peuvent manquer des faiblesses récentes tant que la base n'est pas à jour."
		m.Explain.Action = "Vérifier le service ghost-updater (journal, accès au miroir ou support amovible) dans la vue Bases et mises à jour."
		m.Explain.Urgency = "dans la journée"
	}
	var errs []error
	for _, ch := range b.Channels {
		if err := ch.Send(ctx, m); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// WatchBases runs ReassessPending every minute until ctx ends.
func (w *Workspace) WatchBases(ctx context.Context, alerter updater.Alerter, now func() time.Time, warn func(error)) {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		if _, err := w.ReassessPending(ctx, alerter, now()); err != nil && warn != nil {
			warn(err)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}
