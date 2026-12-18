// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package console

import (
	"os"
	"path/filepath"
	"time"
)

// SourceState is the state of one kind of data shown by the console.
// State is one of:
//   - "absent": nothing was ever collected: an empty page means "not
//     looked", never "no problem";
//   - "ancien": data older than MaxAge: what is shown may be out of date;
//   - "indisponible": the source exists but does not answer;
//   - "ok": recent data.
type SourceState struct {
	ID     string    `json:"id"`
	Label  string    `json:"label"`
	State  string    `json:"state"`
	At     time.Time `json:"at,omitempty"`
	Views  []string  `json:"views"`  // pages that show this data
	Action string    `json:"action"` // what to do when it is absent or old
	Go     string    `json:"go"`     // where to do it
}

// newest returns the modification time of the newest file matching glob.
func newest(glob string) time.Time {
	var t time.Time
	files, _ := filepath.Glob(glob)
	for _, f := range files {
		if st, err := os.Stat(f); err == nil && st.ModTime().After(t) {
			t = st.ModTime()
		}
	}
	return t
}

func ageState(at, now time.Time, max time.Duration) string {
	switch {
	case at.IsZero():
		return "absent"
	case now.Sub(at) > max:
		return "ancien"
	}
	return "ok"
}

func (w *Workspace) sourceStates(now time.Time) []SourceState {
	day := 24 * time.Hour
	eval := newest(w.path("sets", "*.json"))
	pkg := newest(w.path("pkgvuln", "*.json"))
	db := newest(w.path("pkgdb", "osv-*.idx.gz"))
	out := []SourceState{
		{ID: "evaluation", Label: "Évaluation du réseau et constats", State: ageState(eval, now, 30*day), At: eval,
			Views:  []string{"resultats/constats", "resultats/parc", "resultats/surface", "resultats/certificats"},
			Action: "Lancer « Évaluer le réseau » dans l'Assistant", Go: "accueil/assistant"},
		{ID: "releve", Label: "Relevé des machines (paquets installés)", State: ageState(pkg, now, 14*day), At: pkg,
			Views: []string{"resultats/vulns"}, Action: "Lancer « Relever les machines » dans l'Assistant", Go: "accueil/assistant"},
	}
	if !pkg.IsZero() {
		out = append(out, SourceState{ID: "bases", Label: "Base des vulnérabilités connues", State: ageState(db, now, 14*day), At: db,
			Views: []string{"resultats/vulns"}, Action: "Lancer « Télécharger la base d'une distribution »", Go: "accueil/assistant"})
	}
	// KEV and EPSS, from the updater's own state (never from a folder's
	// mere presence).
	kv := SourceState{ID: "veille", Label: "Exploitations actives (KEV) et probabilités (EPSS)", Views: []string{"admin/bases", "resultats/vulns"},
		Action: "Lancer « Mettre à jour les bases » dans l'Assistant", Go: "admin/bases", State: "absent"}
	if bv, err := w.Bases(now); err == nil {
		for _, b := range bv.Bases {
			if b.Base == "kev" && !b.Installed.IsZero() {
				kv.At, kv.State = b.Installed, ageState(b.Installed, now, 7*day)
				if b.State == "failed" {
					kv.Label += " (dernier essai en échec : " + b.LastError + ")"
				}
			}
		}
	}
	out = append(out, kv)
	agents, online := w.apicuCounts(now)
	ag := SourceState{ID: "agents", Label: "Agents de protection Apicu", Views: []string{"surveiller/alertes", "admin/apicu"},
		Action: "Installer un agent depuis l'Assistant", Go: "accueil/assistant"}
	switch {
	case agents == 0:
		ag.State = "absent"
	case online == 0:
		ag.State, ag.Action, ag.Go = "indisponible", "Vérifier que les agents tournent et joignent la console", "admin/agents"
	default:
		ag.State = "ok"
	}
	return append(out, ag)
}

func (w *Workspace) apicuCounts(now time.Time) (agents, online int) {
	for _, a := range w.Agents(now) {
		agents++
		if a.Online {
			online++
		}
	}
	return agents, online
}
