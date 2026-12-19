// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package console

import (
	"context"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io/fs"
	"log"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/ctl"
	"github.com/SamGhosted/SENTINEL/ghost/internal/finding"
	"github.com/SamGhosted/SENTINEL/ghost/internal/report"
)

// The assistants (evolution E1): a first-launch assistant and assistants
// by objective. They explain each step, check its prerequisites and
// propose what comes next; every step is a console action (journaled
// before it runs) or an existing view.

// AssistantConfig is added to the console's Config.
type AssistantConfig struct {
	Runner     Runner
	GhostdData string // ghostd's data directory (default /var/lib/ghost)
}

// Networks are the networks the organisation confirmed: the confirmation
// is the journaled authorization the network assessment relies on.
type Networks struct {
	Ranges      []string `json:"ranges"`
	ConfirmedBy string   `json:"confirmed_by"`
	At          string   `json:"at"`
	Statement   string   `json:"statement"`
}

// NetworksStatement is what the administrator confirms.
const NetworksStatement = "Je confirme que ces réseaux appartiennent à l'organisation ou que j'ai l'autorisation écrite de les évaluer, et j'autorise GHOST à y faire une découverte en lecture seule."

func (w *Workspace) networks() (Networks, bool) {
	var n Networks
	b, err := os.ReadFile(w.path("assistant", "networks.json"))
	if err != nil || json.Unmarshal(b, &n) != nil || len(n.Ranges) == 0 {
		return Networks{}, false
	}
	return n, true
}

// Step is one step of an assistant.
type Step struct {
	ID      string `json:"id"`
	Title   string `json:"title"`
	Explain string `json:"explain"`
	Action  string `json:"action,omitempty"` // console action that does it
	View    string `json:"view,omitempty"`   // console view that does it
	Done    bool   `json:"done"`
	// Status is the verified state: "à jour", "jamais exécuté", "en échec"
	// or "périmé" (never a green tick for data that is absent or old).
	Status  string `json:"status,omitempty"`
	Detail  string `json:"detail,omitempty"`
	Missing string `json:"missing,omitempty"` // unmet prerequisite
}

// Assistant is a guided path.
type Assistant struct {
	ID    string `json:"id"`
	Title string `json:"title"`
	Steps []Step `json:"steps"`
	Next  string `json:"next"` // French: what to do now
}

type facts struct {
	networks, ca, cert, bases, cve, discovery, daemon, mandate, sets, collected, agent, answers bool
	// verified states of the steps that depend on data
	status map[string][2]string // step id -> status, detail
}

// basesStatus reads the updater's state: KEV installed and fresh.
func (s *Server) basesStatus() (bool, string, string) {
	v, err := s.w.Bases(s.cfg.Now())
	if err != nil || len(v.Bases) == 0 {
		return false, "jamais exécuté", "aucune base installée par ghost-updater"
	}
	ok := false
	for _, b := range v.Bases {
		if b.State == "failed" && b.Version == "" {
			return false, "en échec", b.Base + " : " + b.LastError
		}
		if b.Base == "kev" && b.Version != "" {
			ok = true
		}
	}
	if !ok {
		return false, "jamais exécuté", "base KEV absente"
	}
	if len(v.Stale) > 0 {
		return false, "périmé", "absente(s) ou de plus de 7 jours : " + strings.Join(v.Stale, ", ")
	}
	for _, b := range v.Bases {
		if b.State == "failed" {
			return true, "à jour", "dernier essai en échec pour " + b.Base + ", version précédente en service"
		}
	}
	return true, "à jour", ""
}

func (s *Server) facts(ctx context.Context) facts {
	d := s.ghostdData()
	exists := func(p string) bool { _, err := os.Stat(p); return err == nil }
	f := facts{ca: exists(filepath.Join(d, "ca")), cert: exists(filepath.Join(d, "console-tls.crt")) || exists(filepath.Join(d, "console-tls")),
		status: map[string][2]string{}}
	var st, det string
	f.bases, st, det = s.basesStatus()
	f.status["bases"] = [2]string{st, det}
	// Crossing with vulnerabilities is done only once a package inventory
	// has really been assessed against a distribution base.
	f.cve = len(s.w.VulnReports()) > 0
	if !f.cve {
		f.status["cve"] = [2]string{"jamais exécuté", "aucun relevé de paquets évalué : relever une machine Linux, puis télécharger la base de sa distribution"}
	}
	_, f.networks = s.w.networks()
	f.sets = len(s.w.Sets()) > 0
	// A machine's configuration is read only when a collection produced a
	// configuration or package report (a network scan is not one).
	f.collected = len(s.w.ConfigReports()) > 0 || len(s.w.VulnReports()) > 0
	for _, j := range s.jobs.list() {
		if j.Action == "assess" && j.State == "réussi" {
			f.discovery = true
		}
		if j.Action == "collect.run" && j.State != "réussi" && j.State != "en cours" && !f.collected {
			f.status["config"] = [2]string{"en échec", "dernier relevé en échec : voir Accueil › Travaux"}
		}
		if j.Action == "agent.install" && j.State == "réussi" {
			f.agent = true
		}
	}
	// From the stored data, not only this process's job list (lost when
	// the console restarts): a discovery left devices in the inventory or
	// a findings set; an access is a vault with at least one entry.
	if len(s.w.Inventory().List()) > 0 || f.sets {
		f.discovery = true
	}
	if raw, err := os.ReadFile(filepath.Join(d, "vault.json")); err == nil { // #nosec G304 -- the daemon's vault file (entries are encrypted)
		var v struct {
			Entries []json.RawMessage `json:"entries"`
		}
		if json.Unmarshal(raw, &v) == nil && len(v.Entries) > 0 {
			f.agent = true
		}
	}
	if ents, _ := os.ReadDir(s.w.path("apicu", "agents")); len(ents) > 0 {
		f.agent = true
	}
	f.answers = exists(s.w.path("answers.json"))
	if s.cfg.DaemonSock != "" {
		cctx, cancel := context.WithTimeout(ctx, 3*time.Second)
		defer cancel()
		if _, err := ctl.Call(cctx, s.cfg.DaemonSock, ctl.OpPing, "", nil); err == nil {
			f.daemon = true
			if raw, err := ctl.Call(cctx, s.cfg.DaemonSock, ctl.OpMandateList, "", nil); err == nil && len(raw) > 4 && string(raw) != "null" && string(raw) != "[]" {
				f.mandate = true
			}
		}
	}
	return f
}

func (s *Server) ghostdData() string {
	if s.cfg.Assistant.GhostdData != "" {
		return s.cfg.Assistant.GhostdData
	}
	return "/var/lib/ghost"
}

func step(id, title, explain, action, view string, done bool, missing string) Step {
	if done {
		missing = ""
	}
	st := map[bool]string{true: "à jour", false: "jamais exécuté"}[done]
	return Step{ID: id, Title: title, Explain: explain, Action: action, View: view, Done: done, Missing: missing, Status: st}
}

// verified applies the verified states to the steps.
func verified(f facts, as []Assistant) []Assistant {
	for i := range as {
		for j, st := range as[i].Steps {
			if v, ok := f.status[st.ID]; ok {
				as[i].Steps[j].Status, as[i].Steps[j].Detail = v[0], v[1]
				as[i].Steps[j].Done = v[0] == "à jour"
			}
		}
	}
	return as
}

func finish(a Assistant) Assistant {
	for _, st := range a.Steps {
		if !st.Done {
			a.Next = "Étape suivante : " + st.Title + "."
			if st.Missing != "" {
				a.Next += " Avant cela : " + st.Missing + "."
			}
			return a
		}
	}
	a.Next = "Tout est fait. Relancez l'assistant après un changement du réseau ou des accès."
	return a
}

// assistants builds the first-launch assistant and the objective ones.
func (s *Server) assistants(ctx context.Context) []Assistant {
	f := s.facts(ctx)
	noDaemon := map[bool]string{false: "démon GHOST injoignable (sudo systemctl restart ghost@main)"}[f.daemon]
	first := finish(Assistant{ID: "premier-lancement", Title: "Premier lancement", Steps: []Step{
		step("networks", "Confirmer les réseaux", "Indiquez les réseaux de l'organisation. Votre confirmation est l'autorisation, journalisée, qu'utilise la découverte.", "", "assistant/networks", f.networks, ""),
		step("ca", "Créer l'autorité et les certificats", "L'autorité interne signe le certificat de la console et ceux des agents ; le navigateur cesse d'avertir une fois l'autorité installée.", "trust.ca.init", "", f.ca && f.cert, ""),
		step("bases", "Télécharger les bases", "Exploitations actives (KEV), probabilités (EPSS) et bases des distributions (OSV), depuis l'éditeur signé ou les sources officielles.", "bases.update", "", f.bases, ""),
		step("discovery", "Lancer la première découverte", "Machines, services et versions des réseaux confirmés, en lecture seule.", "assess", "", f.discovery, map[bool]string{false: "confirmer les réseaux"}[f.networks]),
		step("access", "Ajouter des accès", "Un compte en lecture (SSH, WinRM, API) ou un agent permet d'aller plus loin : configuration, paquets, journaux.", "agent.install", "parc", f.agent, ""),
	}})
	server := finish(Assistant{ID: "auditer-un-serveur", Title: "Auditer un serveur", Steps: []Step{
		step("discovery", "Découvrir le serveur", "Services et versions exposés.", "assess", "", f.discovery, map[bool]string{false: "confirmer les réseaux"}[f.networks]),
		step("config", "Relever sa configuration", "Confier un accès en lecture (coffre) pour la machine, puis « Relever les machines » : configuration et logiciels installés arrivent dans Résultats.", "collect.run", "", f.collected, ""),
		step("cve", "Croiser avec les vulnérabilités", "Les paquets relevés sont rapprochés des CVE de la base de leur distribution, de KEV et d'EPSS.", "bases.distro", "", f.cve, ""),
		step("report", "Produire le rapport", "Rapport scellé et horodaté, avec les corrections précises.", "", "rapports", false, map[bool]string{false: "déposer au moins un relevé"}[f.sets]),
	}})
	site := finish(Assistant{ID: "proteger-un-site", Title: "Protéger un site", Steps: []Step{
		step("mandate", "Déclarer le périmètre et le mandat", "Sur le serveur GHOST, un administrateur lance « sudo ghost-perimetre » : il déclare les machines autorisées, les opérateurs et approbateurs, puis signe et publie le mandat. Volontairement hors de la console : le périmètre ne s'étend jamais depuis une session web.", "", "", f.mandate, noDaemon),
		step("prepare", "Préparer les contrôles web", "En-têtes de sécurité, fichiers exposés, pages d'administration. Rien n'est lancé à cette étape.", "autorun.prepare", "", false, map[bool]string{false: "déclarer le périmètre (ghost-perimetre)"}[f.mandate]),
		step("approve", "Faire approuver", "Chaque approbateur se connecte avec son propre compte et approuve les demandes en attente.", "approval.approve", "", false, ""),
		step("run", "Lancer les contrôles approuvés", "Le démon revérifie mandat, campagne et approbations.", "autorun.resume", "", false, ""),
		step("apicu", "Mettre Apicu devant le site", "Pare-feu et WAF à huit couches, avec la politique initiale ; les règles se règlent ensuite dans la vue Apicu.", "agent.install", "apicu", f.agent, ""),
	}})
	monitor := finish(Assistant{ID: "surveiller-le-reseau", Title: "Surveiller le réseau", Steps: []Step{
		step("daemon", "Relier le démon", "La surveillance (Blue Team) tourne dans le démon GHOST, installé et relié automatiquement.", "", "", f.daemon, "démon GHOST arrêté : sudo systemctl restart ghost@main"),
		step("mandate", "Déclarer le périmètre", "Sans mandat publié, les journaux reçus sont refusés : sur le serveur, « sudo ghost-perimetre ».", "", "", f.mandate, noDaemon),
		step("sources", "Brancher les sources", "Agents Apicu devant les sites (bouton ci-contre) ; journaux syslog et flux réseau des équipements.", "agent.install", "blue", f.agent, ""),
		step("alerts", "Suivre les alertes", "Vue Blue Team : alertes expliquées en français, réponses proposées soumises à approbation.", "", "blue", f.daemon && f.mandate, ""),
	}})
	nis2 := finish(Assistant{ID: "preparer-nis2", Title: "Préparer un audit NIS2", Steps: []Step{
		step("org", "Répondre au questionnaire organisationnel", "Gouvernance, actifs, personnes, continuité : les réponses alimentent la conformité.", "", "import", f.answers, ""),
		step("tech", "Ajouter les preuves techniques", "Évaluation réseau et relevés de configuration.", "assess", "", f.discovery || f.sets, map[bool]string{false: "confirmer les réseaux"}[f.networks]),
		step("conformity", "Lire l'état de conformité", "Mesures NIS2, ISO 27001 et assurance, avec les écarts.", "", "conformite", f.answers && (f.discovery || f.sets), ""),
		step("register", "Tenir le registre des incidents", "Déclaration en 24 h, 72 h et un mois.", "", "nis2", false, ""),
	}})
	as := verified(f, []Assistant{first, server, site, monitor, nis2})
	for i := range as {
		as[i] = finish(as[i])
	}
	return as
}

//go:embed assistantui
var assistantFS embed.FS

func (s *Server) assistantRoutes() {
	sub, _ := fs.Sub(assistantFS, "assistantui")
	s.mux.Handle("GET /assistant/", http.StripPrefix("/assistant/", http.FileServerFS(sub)))
	s.mux.HandleFunc("GET /api/assistant", s.need(RoleReader, s.assistantGet))
	s.mux.HandleFunc("POST /api/assistant/networks", s.need(RoleAdmin, s.assistantNetworks))
	s.mux.HandleFunc("GET /api/actions", s.need(RoleReader, s.actionsGet))
	s.mux.HandleFunc("POST /api/actions/{id}", s.need(RoleReader, s.actionRun))
	s.mux.HandleFunc("GET /api/jobs", s.need(RoleReader, s.jobsGet))
}

func (s *Server) assistantGet(w http.ResponseWriter, r *http.Request) {
	n, _ := s.w.networks()
	writeJSON(w, http.StatusOK, map[string]any{"assistants": s.assistants(r.Context()), "networks": n, "statement": NetworksStatement})
}

func (s *Server) assistantNetworks(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Ranges  []string
		Confirm bool
	}
	if err := readJSON(r, 8192, &in); err != nil || len(in.Ranges) == 0 || len(in.Ranges) > 64 {
		fail(w, http.StatusBadRequest, "réseaux requis")
		return
	}
	if !in.Confirm {
		fail(w, http.StatusBadRequest, "la confirmation est requise : "+NetworksStatement)
		return
	}
	var clean []string
	for _, x := range in.Ranges {
		p, err := netip.ParsePrefix(strings.TrimSpace(x))
		if err != nil {
			fail(w, http.StatusBadRequest, fmt.Sprintf("%q n'est pas un réseau (ex. 10.66.0.0/24)", x))
			return
		}
		if p.Bits() < 16 && p.Addr().Is4() {
			fail(w, http.StatusBadRequest, "réseau trop large : /16 au plus")
			return
		}
		clean = append(clean, p.Masked().String())
	}
	n := Networks{Ranges: clean, ConfirmedBy: sessionOf(r).User, At: s.cfg.Now().UTC().Format(time.RFC3339), Statement: NetworksStatement}
	s.act(w, r, "assistant.networks.authorized", map[string]string{"ranges": strings.Join(clean, ","), "statement": NetworksStatement}, func() (any, error) {
		b, _ := json.MarshalIndent(n, "", "  ")
		return n, writeAtomic(s.w.path("assistant", "networks.json"), b)
	})
}

func (s *Server) actionsGet(w http.ResponseWriter, r *http.Request) {
	role := sessionOf(r).Role
	var out []Action
	for _, a := range Actions {
		if can(role, a.Role) {
			out = append(out, a)
		}
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) jobsGet(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, s.jobs.list())
}

// inNetworks tells whether every range lies inside a confirmed network.
func inNetworks(ranges string, n Networks) error {
	for _, x := range strings.Split(ranges, ",") {
		p, err := netip.ParsePrefix(x)
		if err != nil {
			a, aerr := netip.ParseAddr(x)
			if aerr != nil {
				return fmt.Errorf("%q n'est pas un réseau", x)
			}
			p = netip.PrefixFrom(a, a.BitLen())
		}
		ok := false
		for _, c := range n.Ranges {
			cp, err := netip.ParsePrefix(c)
			ok = ok || err == nil && cp.Bits() <= p.Bits() && cp.Contains(p.Addr())
		}
		if !ok {
			return fmt.Errorf("%s n'est pas dans les réseaux confirmés (%s)", x, strings.Join(n.Ranges, ", "))
		}
	}
	return nil
}

func (s *Server) actionRun(w http.ResponseWriter, r *http.Request) {
	a, ok := actionByID(r.PathValue("id"))
	if !ok {
		fail(w, http.StatusNotFound, "action inconnue")
		return
	}
	ss := sessionOf(r)
	if !can(ss.Role, a.Role) {
		fail(w, http.StatusForbidden, "rôle insuffisant : "+a.Role+" requis")
		return
	}
	var p map[string]string
	if err := readJSON(r, 8<<20, &p); err != nil {
		fail(w, http.StatusBadRequest, "paramètres invalides")
		return
	}
	if p == nil {
		p = map[string]string{}
	}
	if err := a.validate(p); err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	if a.ID == "assess" {
		n, ok := s.w.networks()
		if !ok {
			fail(w, http.StatusBadRequest, "confirmer d'abord les réseaux dans l'assistant de premier lancement")
			return
		}
		if err := inNetworks(p["range"], n); err != nil {
			fail(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	jobID := fmt.Sprintf("%s-%d", strings.ReplaceAll(a.ID, ".", "-"), s.cfg.Now().UnixNano())
	env := ActionEnv{Data: s.ghostdData(), Sock: s.cfg.DaemonSock, JobDir: s.w.path("jobs", jobID), User: ss.User, Org: s.w.Org, Inventory: s.w.path("inventory", "inventory.json"), Workspace: s.w.path()}
	journalParams := map[string]string{"action": a.ID, "job": jobID}
	for _, x := range a.Params {
		if x.Kind == "secret" {
			journalParams[x.Name] = "(non journalisé)"
		} else if x.Kind == "file" || x.Kind == "optfile" {
			sum := sha256.Sum256([]byte(p[x.Name]))
			journalParams[x.Name] = "sha256:" + hex.EncodeToString(sum[:])
		} else {
			journalParams[x.Name] = p[x.Name]
		}
	}
	if a.run != nil {
		s.act(w, r, "action."+a.ID, journalParams, func() (any, error) {
			v, err := a.run(s, r, env, p)
			if err == nil {
				// The job keeps the parameters, never the result (it may
				// hold a token shown once).
				now := s.cfg.Now().UTC().Format(time.RFC3339)
				s.jobs.mu.Lock()
				if s.jobs.m == nil {
					s.jobs.m = map[string]*Job{}
				}
				s.jobs.m[jobID] = &Job{ID: jobID, Action: a.ID, User: ss.User, Params: journalParams, Started: now, Ended: now, State: "réussi"}
				s.jobs.mu.Unlock()
			}
			return v, err
		})
		return
	}
	prog, args, err := a.build(env, p)
	if err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	if s.cfg.Assistant.Runner == nil {
		fail(w, http.StatusServiceUnavailable, "exécution des actions non configurée (option -bin de la console)")
		return
	}
	journalParams["program"] = prog
	journalParams["args"] = strings.Join(args, " ")
	s.act(w, r, "action."+a.ID, journalParams, func() (any, error) {
		if err := os.MkdirAll(env.JobDir, 0o700); err != nil {
			return nil, err
		}
		for _, x := range a.Params {
			if x.Kind == "file" || ((x.Kind == "secret" || x.Kind == "optfile") && p[x.Name] != "") {
				if err := os.WriteFile(filepath.Join(env.JobDir, x.Name), []byte(p[x.Name]), 0o600); err != nil {
					return nil, err
				}
			}
		}
		j := &Job{ID: jobID, Action: a.ID, User: ss.User, Params: journalParams, Started: s.cfg.Now().UTC().Format(time.RFC3339), State: "en cours"}
		s.jobs.mu.Lock()
		if s.jobs.m == nil {
			s.jobs.m = map[string]*Job{}
		}
		s.jobs.m[jobID] = j
		s.jobs.mu.Unlock()
		snapshot := *j // the response must not read the job while runJob updates it
		log.Printf("action %s (%s) lancée par %s : %s", a.ID, jobID, ss.User, prog)
		go s.runJob(j, a, prog, args, env)
		return snapshot, nil
	})
}

func (s *Server) runJob(j *Job, a Action, prog string, args []string, env ActionEnv) {
	out, errb, code, err := s.cfg.Assistant.Runner.Run(context.Background(), prog, args, env.JobDir)
	for _, x := range a.Params {
		if x.Kind == "secret" || x.Name == "sshkey" { // handed over: never kept by the console
			_ = os.Remove(filepath.Join(env.JobDir, x.Name))
		}
	}
	s.jobs.mu.Lock()
	defer func() {
		// Also in the service journal (journalctl), for diagnosis; the
		// signed audit ledger remains the record.
		log.Printf("action %s (%s) par %s : %s, code %d", j.Action, j.ID, j.User, j.State, j.Code)
		s.jobs.mu.Unlock()
	}()
	j.Ended, j.Code = s.cfg.Now().UTC().Format(time.RFC3339), code
	j.Output, j.Errors = clipText(string(out), 64<<10), clipText(string(errb), 16<<10)
	switch {
	case err != nil:
		j.State, j.Errors = "échec", err.Error()
	case code != 0:
		j.State = "échec"
	default:
		j.State = "réussi"
	}
	_ = s.w.Journal(j.User, "action."+a.ID+".end", map[string]string{"job": j.ID, "state": j.State, "code": fmt.Sprint(code)})
	if a.after != nil {
		a.after(s, env, j)
	}
	if j.State == "réussi" && a.ID == "bases.distro" {
		j.Imported = s.w.reassessPackages()
	}
	if a.ID == "collect.run" {
		j.Imported = s.w.importCollected(filepath.Join(env.JobDir, "exports"))
	}
	if j.State == "réussi" && a.ID == "autorun.resume" {
		// Done: the requests are kept apart, never resubmitted.
		done := filepath.Join(env.Data, "autorun-faites")
		_ = os.MkdirAll(done, 0o700)
		for _, f := range pendingRequests(env.Data) {
			_ = os.Rename(f, filepath.Join(done, filepath.Base(f)))
		}
	}
	if j.State == "réussi" && (a.ID == "assess" || a.ID == "autorun.resume") {
		if msg, err := s.w.importAssess(filepath.Join(env.JobDir, "assess.json")); err == nil {
			j.Imported = msg
		} else {
			j.Imported = "résultat non versé : " + err.Error()
		}
	}
}

func clipText(s string, n int) string {
	if len(s) > n {
		return s[:n] + "\n…"
	}
	return s
}

// importAssess turns an assessment report into findings sets of the
// workspace (one per engine).
func (w *Workspace) importAssess(path string) (string, error) {
	raw, err := os.ReadFile(path) // #nosec G304 -- the job's own output
	if err != nil {
		return "", err
	}
	var rep report.Report
	if err := json.Unmarshal(raw, &rep); err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	by := map[string][]finding.Finding{}
	targets := map[string]map[string]bool{}
	for _, f := range rep.Findings {
		by[f.Engine] = append(by[f.Engine], f.Finding)
		if targets[f.Engine] == nil {
			targets[f.Engine] = map[string]bool{}
		}
		targets[f.Engine][f.Target] = true
	}
	if len(by) == 0 {
		return "aucun constat", nil
	}
	var parts []string
	for eng, fs := range by {
		var ts []string
		for t := range targets[eng] {
			ts = append(ts, t)
		}
		sort.Strings(ts)
		set, err := finding.NewSet(finding.Source{Engine: eng, Technique: fs[0].Technique, Targets: ts, Basis: hex.EncodeToString(sum[:])}, finding.Batch{Findings: fs, Complete: true})
		if err != nil {
			return "", err
		}
		b, err := set.Marshal()
		if err != nil {
			return "", err
		}
		msg, err := w.AddSet(b)
		if err != nil {
			return "", err
		}
		parts = append(parts, msg)
	}
	sort.Strings(parts)
	return strings.Join(parts, " ; "), nil
}
