// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package console

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/apicu"
	"github.com/SamGhosted/SENTINEL/ghost/internal/audit"
	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/conformite"
	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/nis2"
	"github.com/SamGhosted/SENTINEL/ghost/internal/cabinet"
	"github.com/SamGhosted/SENTINEL/ghost/internal/confaudit"
	"github.com/SamGhosted/SENTINEL/ghost/internal/finding"
	"github.com/SamGhosted/SENTINEL/ghost/internal/gouvernance"
	"github.com/SamGhosted/SENTINEL/ghost/internal/inventory"
	"github.com/SamGhosted/SENTINEL/ghost/internal/report"
)

func (s *Server) overview(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.w.Snapshot(s.cfg.Now()))
}

// shownFinding is a finding with the guidance the console displays next to
// it: the risk and the concrete correction (lab correction C12).
type shownFinding struct {
	finding.Finding
	Risk        string `json:"risk,omitempty"`
	Remediation string `json:"remediation"`
	// Merged observations of the same weakness (same target, rule and
	// title) across scans and sources.
	FirstSeen    string   `json:"first_seen"`
	LastSeen     string   `json:"last_seen"`
	Observations int      `json:"observations"`
	Sources      []string `json:"sources"`
	Proofs       []string `json:"proofs"`
}

var sevRank = map[finding.Severity]int{finding.Info: 1, finding.Low: 2, finding.Medium: 3, finding.High: 4}

// mergeFindings groups the repeated findings of every stored set: one row
// per weakness, with its first and last observation, sources and proofs.
func mergeFindings(sets []finding.Set) []shownFinding {
	idx := map[string]int{}
	var out []shownFinding
	add := func(list []string, v string) []string {
		if v == "" {
			return list
		}
		for _, x := range list {
			if x == v {
				return list
			}
		}
		return append(list, v)
	}
	var all []finding.Finding
	src := map[string]string{}
	for _, set := range sets {
		for _, f := range set.Findings {
			all = append(all, f)
			src[f.ID+"|"+f.ObservedAt] = set.Source.Engine + " " + set.Source.Technique
		}
	}
	finding.Sort(all)
	for _, f := range all {
		// Same stable ID (the same weakness, whatever the wording of the
		// version that wrote it), or same target, rule and title.
		k := f.Target + "\x00" + f.Rule + "\x00" + f.Title
		i, ok := idx["id:"+f.ID]
		if !ok {
			i, ok = idx[k]
		}
		if !ok {
			i = len(out)
			out = append(out, shownFinding{Finding: f, FirstSeen: f.ObservedAt, LastSeen: f.ObservedAt})
		}
		idx[k], idx["id:"+f.ID] = i, i
		x := &out[i]
		if f.ObservedAt >= x.LastSeen {
			x.Title = f.Title // the latest wording (French since 0.1.0)
		}
		x.Observations++
		if f.ObservedAt != "" && (x.FirstSeen == "" || f.ObservedAt < x.FirstSeen) {
			x.FirstSeen = f.ObservedAt
		}
		if f.ObservedAt > x.LastSeen {
			x.LastSeen = f.ObservedAt
		}
		if sevRank[f.Severity] > sevRank[x.Severity] {
			x.Severity = f.Severity
		}
		x.Sources = add(x.Sources, strings.TrimSpace(src[f.ID+"|"+f.ObservedAt]))
		x.Proofs = add(x.Proofs, f.Evidence.Ref)
	}
	return out
}

func (s *Server) findings(w http.ResponseWriter, r *http.Request) {
	checks := map[string]confaudit.Check{}
	for _, c := range confaudit.Checks("") {
		checks[c.ID] = c
	}
	out := mergeFindings(s.w.Sets())
	for i := range out {
		f := &out[i]
		f.Remediation = report.Remediation(f.Rule)
		if c, ok := checks[f.Rule]; ok && f.Engine == confaudit.Engine {
			f.Risk, f.Remediation = c.Risk, c.Remediation
		}
	}
	if out == nil {
		out = []shownFinding{}
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) config(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.w.ConfigReports())
}

func (s *Server) vulns(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.w.VulnReports())
}

func (s *Server) conformity(w http.ResponseWriter, r *http.Request) {
	fw := r.URL.Query().Get("fw")
	switch fw {
	case conformite.NIS2, conformite.Insurance, conformite.DORA, conformite.SOC2:
		writeJSON(w, http.StatusOK, s.w.Conformity(fw))
	case "iso":
		soa, err := gouvernance.BuildSoA(gouvernance.Inputs{Organisation: s.w.Org, Org: s.w.OrgReport(), Config: s.w.ConfigReports(),
			Capabilities: map[string][]string{"GHOST Apicu (pare-feu et WAF)": {"8.20", "8.21", "8.23"}, "Journal signé GHOST": {"8.15"}, "Registre NIS2 GHOST": {"5.24", "5.26"}}})
		if err != nil {
			fail(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, soa)
	default:
		fail(w, http.StatusBadRequest, "fw : nis2, assurance, dora, soc2 ou iso")
	}
}

// conformityReport is the dated report of a framework with its proofs
// (B33): ?fw=nis2|dora|soc2|csf|iso27001|assurance&at=YYYY-MM-DD&format=md.
func (s *Server) conformityReport(w http.ResponseWriter, r *http.Request) {
	fw := r.URL.Query().Get("fw")
	if len(conformite.Requirements(fw)) == 0 {
		fail(w, http.StatusBadRequest, "fw : nis2, assurance, dora, soc2, csf ou iso27001")
		return
	}
	at := s.cfg.Now()
	if v := r.URL.Query().Get("at"); v != "" {
		t, err := time.Parse("2006-01-02", v)
		if err != nil {
			fail(w, http.StatusBadRequest, "at : AAAA-MM-JJ")
			return
		}
		at = t
	}
	d, err := s.w.ConformityReport(fw, at)
	if err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	if r.URL.Query().Get("format") == "md" {
		w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Content-Disposition", `attachment; filename="conformite.md"`)
		_, _ = w.Write([]byte(d.Markdown(s.w.Org))) // #nosec G705 -- served as a text/markdown download with nosniff, never rendered as HTML
		return
	}
	writeJSON(w, http.StatusOK, d)
}

func (s *Server) governance(w http.ResponseWriter, r *http.Request) {
	var doc string
	switch r.PathValue("doc") {
	case "pssi":
		doc = gouvernance.PSSI(s.w.Org, s.w.OrgReport(), s.cfg.Now())
	case "ebios":
		var all []finding.Finding
		for _, set := range s.w.Sets() {
			all = append(all, set.Findings...)
		}
		doc = gouvernance.EBIOS(s.w.Org, s.w.OrgReport(), all, s.cfg.Now())
	default:
		fail(w, http.StatusNotFound, "document : pssi ou ebios")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"markdown": doc})
}

func (s *Server) nis2Get(w http.ResponseWriter, r *http.Request) {
	reg, err := s.w.Register()
	if err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	type row struct {
		nis2.Incident
		Assessment nis2.Assessment `json:"assessment"`
		Deadlines  []nis2.Deadline `json:"deadlines"`
	}
	out := []row{}
	for _, in := range reg.Incidents {
		out = append(out, row{in, nis2.Assess(in), nis2.Deadlines(in, s.cfg.Now())})
	}
	writeJSON(w, http.StatusOK, map[string]any{"entity": reg.Entity, "authority": reg.Authority, "dpa": reg.DPA, "incidents": out})
}

func boolp(v string) *bool {
	switch v {
	case "oui":
		t := true
		return &t
	case "non":
		f := false
		return &f
	}
	return nil
}

func (s *Server) nis2Post(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Op, ID, Title, Kind, Description, Severity, Measures string
		SevereDisruption, Malicious, PersonalData            string
	}
	if err := readJSON(r, 64<<10, &in); err != nil {
		fail(w, http.StatusBadRequest, "requête invalide")
		return
	}
	s.act(w, r, "nis2."+in.Op, map[string]string{"incident": in.ID, "kind": in.Kind}, func() (any, error) {
		reg, err := s.w.Register()
		if err != nil {
			return nil, err
		}
		now := s.cfg.Now().UTC()
		switch in.Op {
		case "open":
			if in.ID == "" || in.Title == "" {
				return nil, errors.New("identifiant et titre requis")
			}
			if _, err := reg.Find(in.ID); err == nil {
				return nil, errors.New("identifiant déjà utilisé")
			}
			reg.Incidents = append(reg.Incidents, nis2.Incident{ID: in.ID, Title: in.Title, AwareAt: now, Description: in.Description,
				Sent: map[string]time.Time{}, Exempt: map[string]string{}})
		case "update":
			inc, err := reg.Find(in.ID)
			if err != nil {
				return nil, err
			}
			if in.Description != "" {
				inc.Description = in.Description
			}
			if in.Severity != "" {
				inc.Severity = in.Severity
			}
			if in.Measures != "" {
				inc.Measures = in.Measures
			}
			if p := boolp(in.SevereDisruption); p != nil {
				inc.SevereDisruption = p
			}
			if p := boolp(in.Malicious); p != nil {
				inc.Malicious = p
			}
			if p := boolp(in.PersonalData); p != nil {
				inc.PersonalData = p
			}
		case "sent":
			inc, err := reg.Find(in.ID)
			if err != nil {
				return nil, err
			}
			if inc.Sent == nil {
				inc.Sent = map[string]time.Time{}
			}
			inc.Sent[in.Kind] = now
		case "draft":
			inc, err := reg.Find(in.ID)
			if err != nil {
				return nil, err
			}
			d, n, err := nis2.Draft(reg, *inc, in.Kind, now)
			return map[string]any{"text": d, "missing": n}, err
		default:
			return nil, errors.New("opération : open, update, sent ou draft")
		}
		return map[string]string{"ok": "enregistré"}, s.w.SaveRegister(reg)
	})
}

func (s *Server) upload(w http.ResponseWriter, r *http.Request) {
	kind := r.URL.Query().Get("kind")
	raw, err := io.ReadAll(io.LimitReader(r.Body, 64<<20))
	if err != nil {
		fail(w, http.StatusBadRequest, "lecture impossible")
		return
	}
	s.act(w, r, "upload."+kind, map[string]string{"bytes": fmt.Sprint(len(raw))}, func() (any, error) {
		var msg string
		var err error
		switch kind {
		case "export":
			msg, err = s.w.AddExport(raw)
		case "answers":
			msg, err = s.w.SetAnswers(raw)
		case "set":
			msg, err = s.w.AddSet(raw)
		case "netmap":
			msg, err = s.addNetmap(r.Context(), raw)
		default:
			return nil, errors.New("type : export, answers, set ou netmap")
		}
		return map[string]string{"message": msg}, err
	})
}

func (s *Server) report(w http.ResponseWriter, r *http.Request) {
	var in struct{ Title, Firm, Mandate string }
	_ = readJSON(r, 4096, &in)
	if !s.busy.TryLock() {
		fail(w, http.StatusTooManyRequests, "une génération est déjà en cours")
		return
	}
	defer s.busy.Unlock()
	s.act(w, r, "report.build", nil, func() (any, error) {
		now := s.cfg.Now()
		m := cabinet.Mission{Format: cabinet.MissionFormat, Title: in.Title, Client: s.w.Org, Firm: in.Firm, Auditors: []string{sessionOf(r).User},
			Start: now.AddDate(0, 0, -7).Format("2006-01-02"), End: now.Format("2006-01-02"), Mandate: in.Mandate, Scope: []string{"périmètre du mandat"}}
		if m.Firm == "" {
			m.Firm = "GHOST"
		}
		if m.Mandate == "" {
			m.Mandate = "à préciser"
		}
		raw, _ := json.Marshal(m)
		mission, err := cabinet.ParseMission(raw)
		if err != nil {
			return nil, err
		}
		sets := s.w.Sets()
		if len(sets) == 0 {
			return nil, errors.New("aucun constat : déposer d'abord des relevés ou des réponses")
		}
		d, err := cabinet.Build(cabinet.Input{Mission: mission, Sets: sets, Config: s.w.ConfigReports(), Now: now})
		if err != nil {
			return nil, err
		}
		if org := s.w.OrgReport(); org != nil {
			d.Org = append(d.Org, *org)
		}
		html, err := d.HTML()
		if err != nil {
			return nil, err
		}
		name := "rapport-" + now.UTC().Format("20060102-150405") + ".html"
		if err := writeAtomic(s.w.path("reports", name), []byte(html)); err != nil {
			return nil, err
		}
		key := s.w.key
		seal := cabinet.SealBytes([]byte(html), key, now)
		sb, _ := json.MarshalIndent(seal, "", "  ")
		_ = writeAtomic(s.w.path("reports", name+".seal.json"), sb)
		res := map[string]any{"name": name, "findings": len(d.Items), "risk": d.Overall}
		if st, err := s.stampReport(r.Context(), name, []byte(html)); err != nil {
			res["timestamp_error"] = err.Error()
		} else if st != "" {
			res["timestamp"] = st
		}
		return res, nil
	})
}

func (s *Server) reportLatest(w http.ResponseWriter, r *http.Request) {
	files, _ := filepath.Glob(s.w.path("reports", "rapport-*.html"))
	if len(files) == 0 {
		fail(w, http.StatusNotFound, "aucun rapport")
		return
	}
	sort.Strings(files)
	raw, err := os.ReadFile(files[len(files)-1])
	if err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="`+filepath.Base(files[len(files)-1])+`"`)
	_, _ = w.Write(raw)
}

func (s *Server) apicuGet(w http.ResponseWriter, r *http.Request) {
	pub, _ := s.w.ApicuPublicKey()
	pols := map[string]apicu.Policy{}
	agents := s.w.Agents(s.cfg.Now())
	for _, a := range agents {
		if p, err := s.w.PolicySource(a.ID); err == nil {
			pols[a.ID] = p
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"agents": agents, "policies": pols, "layers": LayerNames, "key_id": apicu.KeyID(pub),
		"banned": s.recentBans(s.cfg.Now())})
}

// bannedAddr is an address an agent refused as banned within the last hour
// (a ban lasts one hour): the console lists them with a "lift" button.
type bannedAddr struct {
	Agent  string    `json:"agent"`
	Client string    `json:"client"`
	Last   time.Time `json:"last"`
	Count  int       `json:"count"`
}

func (s *Server) recentBans(now time.Time) []bannedAddr {
	idx := map[string]int{}
	var out []bannedAddr
	for _, e := range s.w.ApicuEvents(20000) {
		if e.Rule != "NET-BANNED" || now.Sub(e.Time) > time.Hour {
			continue
		}
		k := e.Agent + "\x00" + e.Client
		if i, ok := idx[k]; ok {
			out[i].Count++
			if e.Time.After(out[i].Last) {
				out[i].Last = e.Time
			}
			continue
		}
		idx[k] = len(out)
		out = append(out, bannedAddr{Agent: e.Agent, Client: e.Client, Last: e.Time, Count: 1})
	}
	return out
}

// apicuUnban publishes a signed policy that lifts the ban of one address on
// one agent (lab correction C21: restarting the agent was the only way).
func (s *Server) apicuUnban(w http.ResponseWriter, r *http.Request) {
	var in struct{ Agent, Address string }
	if err := readJSON(r, 1024, &in); err != nil {
		fail(w, http.StatusBadRequest, "requête invalide")
		return
	}
	a, err := netip.ParseAddr(in.Address)
	if err != nil {
		fail(w, http.StatusBadRequest, "adresse invalide")
		return
	}
	s.act(w, r, "apicu.unban", map[string]string{"agent": in.Agent, "address": a.String()}, func() (any, error) {
		p, err := s.w.PolicySource(in.Agent)
		if err != nil {
			return nil, err
		}
		p.Network.Unban = []string{a.String()}
		v, err := s.w.PublishPolicy(p)
		return map[string]any{"policy_version": v, "message": "bannissement de " + a.String() + " levé à la prochaine synchronisation de l'agent (10 s)"}, err
	})
}

func (s *Server) apicuEvents(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	text, layer, action := strings.ToLower(q.Get("q")), q.Get("layer"), q.Get("action")
	out := []storedEvent{}
	for _, e := range s.w.ApicuEvents(20000) {
		if layer != "" && fmt.Sprint(e.Level) != layer {
			continue
		}
		if action != "" && e.Action != action {
			continue
		}
		if text != "" && !strings.Contains(strings.ToLower(e.Client+" "+e.Path+" "+e.Rule+" "+e.Reason+" "+e.Agent), text) {
			continue
		}
		out = append(out, e)
		if len(out) >= 500 {
			break
		}
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) apicuAgent(w http.ResponseWriter, r *http.Request) {
	var in struct {
		ID    string
		HTTPS bool // the protected site is served over TLS by the agent (layer 3 then refuses plain HTTP)
	}
	if err := readJSON(r, 1024, &in); err != nil {
		fail(w, http.StatusBadRequest, "requête invalide")
		return
	}
	s.act(w, r, "apicu.agent.add", map[string]string{"agent": in.ID, "https": fmt.Sprint(in.HTTPS)}, func() (any, error) {
		tok, err := s.w.Hub().NewAgentToken(in.ID)
		if err != nil {
			return nil, err
		}
		v, err := s.w.PublishPolicy(apicu.DefaultPolicy(in.ID, in.HTTPS))
		return map[string]any{"token": tok, "policy_version": v}, err
	})
}

// apicuPolicy changes the per-layer modes and the main settings of an
// agent's policy, then signs and publishes the next version.
func (s *Server) apicuPolicy(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Agent     string
		Layers    map[string]apicu.LayerConfig
		Paranoia  int
		Rate      float64
		Protected []string
		Deny      []string
	}
	if err := readJSON(r, 64<<10, &in); err != nil {
		fail(w, http.StatusBadRequest, "requête invalide")
		return
	}
	s.act(w, r, "apicu.policy", map[string]string{"agent": in.Agent}, func() (any, error) {
		p, err := s.w.PolicySource(in.Agent)
		if err != nil {
			return nil, err
		}
		if in.Layers != nil {
			p.Layers = in.Layers
		}
		if in.Paranoia >= 1 && in.Paranoia <= 4 {
			p.WAF.Paranoia = in.Paranoia
		}
		if in.Rate > 0 {
			p.Network.Rate = in.Rate
		}
		if in.Protected != nil {
			p.Identity.Protected = in.Protected
		}
		if in.Deny != nil {
			p.Network.Deny = in.Deny
		}
		p.Network.Unban = nil // a lift applies once, never carried to the next policy
		v, err := s.w.PublishPolicy(p)
		return map[string]any{"policy_version": v}, err
	})
}

func (s *Server) apicuToken(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Host  string
		Paths []string
		Hours int
	}
	if err := readJSON(r, 4096, &in); err != nil || in.Host == "" || len(in.Paths) == 0 {
		fail(w, http.StatusBadRequest, "site et chemins requis")
		return
	}
	// The console login already required the TOTP code: this is the MFA
	// the layer-8 token certifies.
	s.act(w, r, "apicu.token", map[string]string{"host": in.Host, "paths": strings.Join(in.Paths, ",")}, func() (any, error) {
		tok, err := s.w.AccessToken(sessionOf(r).User, in.Host, in.Paths, time.Duration(in.Hours)*time.Hour)
		return map[string]string{"token": tok}, err
	})
}

func (s *Server) journal(w http.ResponseWriter, r *http.Request) {
	pub, ok := s.w.key.Public().(ed25519.PublicKey)
	if !ok {
		fail(w, http.StatusInternalServerError, "clé du journal illisible")
		return
	}
	type entry struct {
		Seq   uint64            `json:"seq"`
		Time  time.Time         `json:"time"`
		Actor string            `json:"actor"`
		Kind  string            `json:"kind"`
		Data  map[string]string `json:"data"`
	}
	var out []entry
	rep, err := audit.ReadVerified(s.w.path("ledger"), []ed25519.PublicKey{pub}, nil, func(e audit.Entry) error {
		out = append(out, entry{e.Seq, e.Event.Time, e.Event.Actor, e.Event.Kind, e.Event.Data})
		if len(out) > 1000 {
			out = out[1:]
		}
		return nil
	})
	if err != nil {
		fail(w, http.StatusConflict, "JOURNAL NON VÉRIFIABLE : "+err.Error())
		return
	}
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	writeJSON(w, http.StatusOK, map[string]any{"verified": true, "entries": rep.Entries, "checkpoints": rep.Checkpoints,
		"unsigned_tail": rep.UnanchoredEntries, "events": out})
}

// hostRetire takes an obsolete host out of the views (lab correction C29):
// its results are archived, never erased, and the action is journaled.
func (s *Server) hostRetire(w http.ResponseWriter, r *http.Request) {
	var in struct{ Target string }
	if err := readJSON(r, 1024, &in); err != nil || in.Target == "" {
		fail(w, http.StatusBadRequest, "requête invalide")
		return
	}
	s.act(w, r, "host.retire", map[string]string{"target": in.Target}, func() (any, error) {
		n, err := s.w.RetireHost(in.Target, s.cfg.Now())
		return map[string]any{"moved": n, "message": fmt.Sprintf("%s retiré (%d fichier(s) archivé(s))", in.Target, n)}, err
	})
}

// inventory returns the central device record (E3): the list of devices with
// their merged fields, for the network-map / asset view.
func (s *Server) inventory(w http.ResponseWriter, r *http.Request) {
	inv := s.w.Inventory()
	devs := inv.List()
	writeJSON(w, http.StatusOK, map[string]any{"devices": devs, "history": lastChanges(inv, 50), "stages": s.stages(devs)})
}

// deviceStage tells how far GHOST went with one machine: discovered on the
// network only, inventoried (configuration read with an access), or
// evaluated (its packages compared with the vulnerability bases).
type deviceStage struct {
	Stage     string `json:"stage"` // découvert, inventorié, évalué
	Collected string `json:"collected,omitempty"`
	Packages  int    `json:"packages,omitempty"`
	Vulns     int    `json:"vulns"`
	Ecosystem string `json:"ecosystem,omitempty"`
	Missing   string `json:"missing,omitempty"` // what is needed to go further
}

func (s *Server) stages(devs []*inventory.Device) map[string]deviceStage {
	names := func(d *inventory.Device) map[string]bool {
		m := map[string]bool{}
		for _, a := range d.Addresses {
			m[a] = true
		}
		if d.Hostname.Value != "" {
			m[d.Hostname.Value] = true
		}
		for _, a := range d.Aliases {
			m[a] = true
		}
		return m
	}
	confs, vulns := s.w.ConfigReports(), s.w.VulnReports()
	out := map[string]deviceStage{}
	for _, d := range devs {
		n := names(d)
		st := deviceStage{Stage: "découvert", Missing: "confier un accès en lecture (coffre) puis « Relever les machines »"}
		for _, c := range confs {
			hit := n[c.Host]
			if c.Identity != nil {
				for _, a := range c.Identity.Addresses {
					hit = hit || n[a]
				}
			}
			if hit && c.CollectedAt > st.Collected {
				st.Stage, st.Collected = "inventorié", c.CollectedAt
				st.Missing = "télécharger la base de sa distribution pour comparer ses paquets aux CVE"
			}
		}
		for _, r := range vulns {
			if n[r.Host] {
				st.Stage, st.Packages, st.Vulns, st.Ecosystem, st.Missing = "évalué", r.Packages, len(r.Vulns), r.Ecosystem, ""
			}
		}
		out[d.ID] = st
	}
	return out
}

func lastChanges(inv *inventory.Inventory, n int) []inventory.Change {
	h := inv.History
	if len(h) > n {
		h = h[len(h)-n:]
	}
	out := make([]inventory.Change, 0, len(h))
	for i := len(h) - 1; i >= 0; i-- {
		out = append(out, h[i])
	}
	return out
}
