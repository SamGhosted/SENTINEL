// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package console

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/ctl"
)

// Demonstration workspace (A7). "ghost-console demo" builds a workspace of
// its own, filled with fictitious data (inventory, findings, detection
// alerts, simulated responses), so that GHOST can be shown without a client.
// Three rules keep it apart from real data:
//   - it is created only in an empty (or new) directory, and marked there
//     (DEMONSTRATION.json) before anything else is written;
//   - a marked workspace is served in demonstration mode whatever command
//     opens it: banner in every screen, nothing reaches ghostd, every change
//     (import, action, response) is refused, nothing is sent;
//   - the other commands (init, serve, user-add…) refuse a marked workspace,
//     and "demo" refuses a directory that already holds data.
// The fictitious hosts use the documentation addresses (192.0.2.0/24,
// RFC 5737): no real network can be mistaken for them.

// DemoOrg is the organization name of the demonstration workspace.
const DemoOrg = "DÉMONSTRATION — Exemple SARL"

const demoMarker = "DEMONSTRATION.json"

type demoMark struct {
	Demo    bool      `json:"demo"`
	Created time.Time `json:"created"`
	Filled  time.Time `json:"filled,omitzero"`
	Note    string    `json:"note"`
}

// IsDemo tells whether dir is a demonstration workspace.
func IsDemo(dir string) bool {
	_, err := os.Stat(filepath.Join(dir, demoMarker))
	return err == nil
}

// PrepareDemo makes dir a demonstration workspace: a new or empty directory
// is marked; an existing demonstration is kept; any other directory is
// refused, so that demonstration data never sits beside real data.
func PrepareDemo(dir string, now time.Time) error {
	if IsDemo(dir) {
		return nil
	}
	entries, err := os.ReadDir(dir)
	switch {
	case errors.Is(err, os.ErrNotExist):
	case err != nil:
		return err
	case len(entries) > 0:
		return fmt.Errorf("%s contient déjà des données : l'espace de démonstration se crée dans un répertoire vide, jamais à côté de données réelles", dir)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	return writeMark(dir, demoMark{Demo: true, Created: now.UTC(),
		Note: "Espace de DÉMONSTRATION (ghost-console demo) : données fictives, aucune action exécutée."})
}

func writeMark(dir string, m demoMark) error {
	b, err := json.MarshalIndent(m, "", " ")
	if err != nil {
		return err
	}
	return writeAtomic(filepath.Join(dir, demoMarker), b)
}

func readMark(dir string) (demoMark, error) {
	var m demoMark
	b, err := os.ReadFile(filepath.Join(dir, demoMarker)) // #nosec G304 -- inside the workspace
	if err != nil {
		return m, err
	}
	return m, json.Unmarshal(b, &m)
}

// FillDemo puts the fictitious data in a demonstration workspace, once. It
// returns false when the workspace was already filled.
func FillDemo(w *Workspace, now time.Time) (bool, error) {
	m, err := readMark(w.Dir)
	if err != nil || !m.Demo {
		return false, errors.New("pas un espace de démonstration")
	}
	if !m.Filled.IsZero() {
		return false, nil
	}
	if err := w.Journal("ghost-console", "demo.fill", map[string]string{"note": "données fictives de démonstration"}); err != nil {
		return false, err
	}
	for _, raw := range demoExports(now) {
		if _, err := w.AddExport(raw); err != nil {
			return false, err
		}
	}
	if err := fillHomeDemo(w, now); err != nil {
		return false, err
	}
	m.Filled = now.UTC()
	return true, writeMark(w.Dir, m)
}

// demoExports are collector exports of four fictitious machines, some well
// configured, some not, so that every screen has something to show.
func demoExports(now time.Time) [][]byte {
	at := func(h int) string { return now.Add(-time.Duration(h) * time.Hour).UTC().Format(time.RFC3339) }
	list := []string{
		`{"format":"ghost.confcollect.v1","platform":"windows","host":"PC-COMPTA-01","collected_at":"` + at(3) + `","collector":"demonstration",
 "identity":{"machine_id":"d3m0000000000001","addresses":["192.0.2.21"]},
 "data":{"updates":{"days_since_last":94},"firewall":{"disabled_profiles":["Public"]},"defender":{"realtime":true},
 "bitlocker":{"system_drive_protected":false},"smb":{"smb1_enabled":true,"signing_required":false},
 "rdp":{"enabled":true,"nla":false},"accounts":{"local_admins":["Administrateur","comptable","stagiaire"]},
 "lsa":{"run_as_ppl":false},"logging":{"ps_script_block":false},"autorun":{"disabled_all":false}}}`,
		`{"format":"ghost.confcollect.v1","platform":"windows","host":"PC-DIRECTION","collected_at":"` + at(5) + `","collector":"demonstration",
 "identity":{"machine_id":"d3m0000000000002","addresses":["192.0.2.22"]},
 "data":{"updates":{"days_since_last":6},"firewall":{"disabled_profiles":[]},"defender":{"realtime":true},
 "bitlocker":{"system_drive_protected":true},"smb":{"smb1_enabled":false,"signing_required":true},
 "rdp":{"enabled":false,"nla":true},"accounts":{"local_admins":["Administrateur"]},
 "lsa":{"run_as_ppl":true},"logging":{"ps_script_block":true},"autorun":{"disabled_all":true}}}`,
		`{"format":"ghost.confcollect.v1","platform":"linux","host":"srv-web-01","collected_at":"` + at(2) + `","collector":"demonstration",
 "identity":{"machine_id":"d3m0000000000003","addresses":["192.0.2.10"]},
 "data":{"sshd":{"permitrootlogin":"yes","passwordauthentication":"yes"},
 "sysctl":{"kernel.randomize_va_space":2,"net.ipv4.ip_forward":"1"},"firewall":{"active":false},"accounts":{"uid0":["root"]}}}`,
		`{"format":"ghost.confcollect.v1","platform":"linux","host":"srv-sauvegarde","collected_at":"` + at(8) + `","collector":"demonstration",
 "identity":{"machine_id":"d3m0000000000004","addresses":["192.0.2.12"]},
 "data":{"sshd":{"permitrootlogin":"no","passwordauthentication":"no"},
 "sysctl":{"kernel.randomize_va_space":2,"net.ipv4.ip_forward":"0"},"firewall":{"active":true},"accounts":{"uid0":["root"]}}}`,
	}
	out := make([][]byte, len(list))
	for i, s := range list {
		out[i] = []byte(s)
	}
	return out
}

// demoWriteAllowed lists the only changes a demonstration accepts: logging
// in and out, and the language of the screens.
func demoWriteAllowed(r *http.Request) bool {
	if r.Method == http.MethodGet || r.Method == http.MethodHead {
		return true
	}
	p := r.URL.Path
	return strings.HasPrefix(p, "/api/login") || p == "/api/logout" || p == "/api/me/lang"
}

// demoDaemon answers, in a demonstration, the reads that ghostd answers for
// a real instance. Nothing reaches a daemon.
func (s *Server) demoDaemon(w http.ResponseWriter, op string) {
	now := s.cfg.Now().UTC()
	ago := func(m int) time.Time { return now.Add(-time.Duration(m) * time.Minute) }
	ent := func(kind, v string) map[string]string {
		return map[string]string{"org": DemoOrg, "kind": kind, "value": v}
	}
	var v any
	switch op {
	case ctl.OpBlueAlerts:
		v = []map[string]any{
			{"id": "demo-a1", "rule": "ghost.auth.bruteforce", "title": "Mots de passe essayés en série sur srv-web-01 (SSH)", "severity": "high", "org": DemoOrg,
				"entity": ent("ip", "198.51.100.77"), "count": 412, "first_seen": ago(95), "last_seen": ago(12), "attack": []string{"T1110"}},
			{"id": "demo-a2", "rule": "ghost.auth.new_admin", "title": "Nouveau compte administrateur local sur PC-COMPTA-01", "severity": "high", "org": DemoOrg,
				"entity": ent("host", "PC-COMPTA-01"), "count": 1, "first_seen": ago(240), "last_seen": ago(240), "attack": []string{"T1136.001"}},
			{"id": "demo-a3", "rule": "ghost.net.spike", "title": "Envoi inhabituel vers Internet depuis 192.0.2.21", "severity": "medium", "org": DemoOrg,
				"entity": ent("ip", "192.0.2.21"), "count": 3, "first_seen": ago(400), "last_seen": ago(380)},
			{"id": "demo-a4", "rule": "ghost.source.silent", "title": "Source « pare-feu » muette depuis 2 h", "severity": "medium", "org": DemoOrg,
				"entity": ent("source", "pare-feu"), "count": 1, "first_seen": ago(120), "last_seen": ago(1)},
			{"id": "demo-a5", "rule": "ghost.web.scan", "title": "Exploration de pages d'administration sur le site public", "severity": "low", "org": DemoOrg,
				"entity": ent("ip", "203.0.113.9"), "count": 57, "first_seen": ago(720), "last_seen": ago(700)},
		}
	case ctl.OpBlueResponses:
		v = []map[string]any{
			{"id": "demo-r1", "alert": "demo-a1", "rule": "ghost.auth.bruteforce", "action": "address-block", "mode": "proposed", "status": "awaiting_approval", "org": DemoOrg,
				"request": map[string]any{"targets": []string{"198.51.100.77"}}, "updated": ago(10),
				"reasons": []string{"action L5 : deux approbations signées requises, dont une du client"}},
			{"id": "demo-r2", "alert": "demo-a2", "rule": "ghost.auth.new_admin", "action": "account-disable", "mode": "proposed", "status": "proposed", "org": DemoOrg,
				"request": map[string]any{"targets": []string{"PC-COMPTA-01\\stagiaire"}}, "updated": ago(230)},
			{"id": "demo-r3", "alert": "demo-a5", "rule": "ghost.web.scan", "action": "address-block", "mode": "auto", "status": "executed", "org": DemoOrg,
				"request": map[string]any{"targets": []string{"203.0.113.9"}}, "updated": ago(690), "expires_at": now.Add(18 * time.Hour),
				"summary": "Simulation : adresse bloquée 24 h sur le pare-feu (aucun équipement réel n'a été modifié)."},
		}
	case ctl.OpBlueHealth:
		v = map[string]any{"status": "ok (démonstration)", "sources": 3, "silent_sources": []string{"pare-feu"}, "alerts_24h": 5, "ledger": "vérifié"}
	case ctl.OpBlueStatus:
		v = map[string]any{"sources": 3, "events_24h": 18420, "alerts_24h": 5}
	case ctl.OpBlueSourcesHealth:
		last := func(m int) *time.Time { t := ago(m); return &t }
		v = ctl.SourcesHealth{At: now, Blind: 1, Sources: []ctl.SourceHealth{
			{Source: "pare-feu", Org: DemoOrg, Mandate: "demo", Status: ctl.HealthSilent, LastEvent: last(125), ExpectedSeconds: 1800, LagSeconds: 7500,
				Received: 52000, Accepted: 51988, Rejected: map[string]uint64{"malformed": 12}, Connector: "syslog", ConnectorRunning: true, Since: ago(43200)},
			{Source: "postes-windows", Org: DemoOrg, Mandate: "demo", Status: ctl.HealthOK, Covered: true, LastEvent: last(1), ExpectedSeconds: 900, LagSeconds: 60,
				RatePerMinute: 11.5, Received: 160310, Accepted: 160310, Rejected: map[string]uint64{}, Connector: "agent", ConnectorRunning: true, Since: ago(43200)},
			{Source: "srv-web-01", Org: DemoOrg, Mandate: "demo", Status: ctl.HealthOK, Covered: true, LastEvent: last(2), ExpectedSeconds: 900, LagSeconds: 120,
				RatePerMinute: 3.2, Received: 40211, Accepted: 40190, Rejected: map[string]uint64{"too_old": 21}, Connector: "file", ConnectorRunning: true, Since: ago(43200)},
		}}
	default:
		v = []any{}
	}
	writeJSON(w, http.StatusOK, v)
}
