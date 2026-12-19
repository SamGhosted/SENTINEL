// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package console

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/conformite"
	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/nis2"
	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/notify"
	"github.com/SamGhosted/SENTINEL/ghost/internal/cabinet"
	"github.com/SamGhosted/SENTINEL/ghost/internal/confaudit"
	"github.com/SamGhosted/SENTINEL/ghost/internal/finding"
	"github.com/SamGhosted/SENTINEL/ghost/internal/gouvernance"
	"github.com/SamGhosted/SENTINEL/ghost/internal/pdf"
	"github.com/SamGhosted/SENTINEL/ghost/internal/trends"
)

// Management view, trends and PDF reports (E11).

// Trends opens the workspace's history.
func (w *Workspace) Trends() (*trends.Store, error) { return trends.Open(w.path("history")) }

// TakeSnapshot records today's state in the history: the global score, a
// score per machine (configuration reviews) and per domain (share of the
// checks passed), and the findings present.
func (w *Workspace) TakeSnapshot(now time.Time) (trends.Snapshot, error) {
	ov := w.Snapshot(now)
	sn := trends.Snapshot{At: now, Global: ov.Score, Hosts: map[string]int{}, Domains: map[string]int{}, Findings: map[string]trends.Finding{}}
	pass, total := map[string]int{}, map[string]int{}
	for _, r := range w.ConfigReports() {
		sn.Hosts[r.Host] = r.Score
		for _, res := range r.Results {
			if res.Status == confaudit.Pass || res.Status == confaudit.Fail {
				total[res.Domain]++
				if res.Status == confaudit.Pass {
					pass[res.Domain]++
				}
			}
		}
	}
	for d, n := range total {
		sn.Domains[d] = 100 * pass[d] / n
	}
	for _, s := range w.Sets() {
		for _, f := range s.Findings {
			if f.Severity == finding.Info || len(sn.Findings) >= trends.MaxFindings {
				continue
			}
			sn.Findings[f.ID] = trends.Finding{Title: f.Title, Target: f.Target, Severity: string(f.Severity)}
		}
	}
	st, err := w.Trends()
	if err != nil {
		return sn, err
	}
	return sn, st.Record(sn)
}

// Risk is one of the main risks, in plain language.
type Risk struct {
	Title    string `json:"title"`
	Target   string `json:"target"`
	Severity string `json:"severity"`
	Plain    string `json:"plain"`
}

// Direction is the management view.
type Direction struct {
	Org        string            `json:"org"`
	At         time.Time         `json:"at"`
	Score      int               `json:"score"`
	Factors    []Factor          `json:"score_factors"`
	RiskWhy    []string          `json:"risk_why"`
	Risk       string            `json:"risk"`
	Evolution  trends.Curve      `json:"evolution"` // 12 months
	TopRisks   []Risk            `json:"top_risks"` // the 5 main ones
	Progress   trends.Comparison `json:"progress"`  // over the last 30 days
	NIS2       int               `json:"nis2_percent"`
	NIS2Detail map[string]int    `json:"nis2_detail"`
}

var plainBySev = map[finding.Severity]string{
	finding.High:   "Un acteur non autorisé pourrait s'en servir facilement : à corriger en priorité, dans la semaine.",
	finding.Medium: "Une faiblesse réelle, plus difficile à exploiter : à corriger dans le mois.",
	finding.Low:    "Un point d'hygiène : à corriger lors de la prochaine maintenance.",
}

// Direction builds the management view (and records today's snapshot).
func (w *Workspace) Direction(now time.Time) (Direction, error) {
	if _, err := w.TakeSnapshot(now); err != nil {
		return Direction{}, err
	}
	ov := w.Snapshot(now)
	st, _ := w.Trends()
	d := Direction{Org: w.Org, At: now.UTC(), Score: ov.Score, Factors: ov.Factors, RiskWhy: ov.RiskWhy, Risk: ov.Risk, Evolution: st.Months(trends.What{}, 12, now), TopRisks: []Risk{}}
	var all []finding.Finding
	for _, s := range w.Sets() {
		all = append(all, s.Findings...)
	}
	rank := map[finding.Severity]int{finding.High: 3, finding.Medium: 2, finding.Low: 1}
	sort.SliceStable(all, func(i, j int) bool { return rank[all[i].Severity] > rank[all[j].Severity] })
	seen := map[string]bool{}
	for _, f := range all {
		if len(d.TopRisks) == 5 || f.Severity == finding.Info {
			break
		}
		if seen[f.Title] {
			continue
		}
		seen[f.Title] = true
		d.TopRisks = append(d.TopRisks, Risk{Title: f.Title, Target: f.Target, Severity: string(f.Severity), Plain: plainBySev[f.Severity]})
	}
	if c, err := st.Compare(now.AddDate(0, 0, -30).Format("2006-01-02"), now.Format("2006-01-02")); err == nil {
		d.Progress = c
	} else if c, err := st.Compare(now.Format("2006-01-02"), now.Format("2006-01-02")); err == nil {
		// No snapshot is 30 days old yet: every finding present appeared
		// within the period, so it is new rather than persistent.
		c.New, c.Persistent = append(c.New, c.Persistent...), []trends.Item{}
		d.Progress = c
	}
	r := w.Conformity(conformite.NIS2)
	d.NIS2Detail = r.Counts
	if total := len(r.Lines) - r.Counts[conformite.NotAssessed]; total > 0 {
		d.NIS2 = (100*r.Counts[conformite.Covered] + 50*r.Counts[conformite.Partial]) / total
	}
	return d, nil
}

func (s *Server) directionGet(w http.ResponseWriter, r *http.Request) {
	d, err := s.w.Direction(s.cfg.Now())
	if err != nil {
		fail(w, http.StatusServiceUnavailable, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, d)
}

func (s *Server) trendsGet(w http.ResponseWriter, r *http.Request) {
	st, err := s.w.Trends()
	if err != nil {
		fail(w, http.StatusServiceUnavailable, err.Error())
		return
	}
	q := r.URL.Query()
	if from, to := q.Get("from"), q.Get("to"); from != "" || to != "" {
		c, err := st.Compare(from, to)
		if err != nil {
			fail(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, c)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"curve": st.Months(trends.What{Host: q.Get("host"), Domain: q.Get("domain")}, 12, s.cfg.Now()), "days": st.Days()})
}

// PDF report kinds.
const (
	PDFDirection  = "direction"
	PDFAudit      = "audit"
	PDFNIS2       = "nis2"
	PDFGovernance = "governance"
)

var sevFR = map[string]string{"high": "élevée", "medium": "moyenne", "low": "faible", "info": "information"}

// BuildPDF writes one report as PDF.
func (w *Workspace) BuildPDF(kind string, now time.Time) ([]byte, error) {
	titles := map[string]string{PDFDirection: "Tableau de direction", PDFAudit: "Rapport d'audit", PDFNIS2: "Conformité NIS2", PDFGovernance: "Gouvernance de la sécurité"}
	title, ok := titles[kind]
	if !ok {
		return nil, errors.New("type de rapport : direction, audit, nis2 ou governance")
	}
	d := pdf.New(title+" — "+w.Org, now)
	d.SetFooter("GHOST — " + w.Org + " — " + now.UTC().Format("2006-01-02") + " — scellé Ed25519")
	d.H1(title)
	d.Note("Organisation : " + w.Org + ". Établi le " + now.UTC().Format("02/01/2006 15:04") + " (UTC) par GHOST, à partir des évaluations autorisées conservées dans la console.")
	switch kind {
	case PDFDirection:
		dir, err := w.Direction(now)
		if err != nil {
			return nil, err
		}
		d.KeyFigures([][2]string{{fmt.Sprintf("%d/100", dir.Score), "score global de sécurité"}, {fmt.Sprintf("%d %%", dir.NIS2), "conformité NIS2"},
			{fmt.Sprint(len(dir.Progress.Fixed)), "constats corrigés sur 30 jours"}, {fmt.Sprint(len(dir.Progress.New)), "nouveaux constats sur 30 jours"}})
		d.P("Niveau de risque : " + dir.Risk + ".")
		d.Chart("Évolution du score sur 12 mois", dir.Evolution.Labels, []pdf.Series{{Name: "score global", Values: dir.Evolution.Values}}, 0, 100)
		d.H2("Les cinq risques principaux")
		if len(dir.TopRisks) == 0 {
			d.P("Aucun risque relevé par les évaluations conservées.")
		}
		var items []string
		for _, r := range dir.TopRisks {
			items = append(items, fmt.Sprintf("%s (%s, gravité %s). %s", r.Title, r.Target, sevFR[r.Severity], r.Plain))
		}
		d.Bullets(items)
		d.H2("Avancement des corrections")
		d.P(fmt.Sprintf("Depuis le %s : %d constat(s) corrigé(s), %d nouveau(x), %d toujours présent(s).", dir.Progress.From,
			len(dir.Progress.Fixed), len(dir.Progress.New), len(dir.Progress.Persistent)))
	case PDFAudit:
		sets := w.Sets()
		if len(sets) == 0 {
			return nil, errors.New("aucun constat : déposer d'abord des relevés")
		}
		m, _ := cabinet.ParseMission(mustJSON(cabinet.Mission{Format: cabinet.MissionFormat, Title: title, Client: w.Org, Firm: "GHOST",
			Start: now.AddDate(0, 0, -7).Format("2006-01-02"), End: now.Format("2006-01-02"), Mandate: "à préciser", Scope: []string{"périmètre du mandat"}}))
		doc, err := cabinet.Build(cabinet.Input{Mission: m, Sets: sets, Config: w.ConfigReports(), Now: now})
		if err != nil {
			return nil, err
		}
		d.P("Appréciation globale : " + doc.Overall + ".")
		var rows [][]string
		for _, it := range doc.Items {
			t := it.TitleFR
			if t == "" {
				t = it.Title
			}
			rows = append(rows, []string{it.Ref, t, it.Target, sevFR[string(it.Severity)], it.Remediation})
		}
		d.H2("Constats")
		d.Table([]string{"Réf.", "Constat", "Cible", "Gravité", "Correction"}, rows, []float64{0.6, 2.2, 1.2, 0.8, 2.6})
		if len(doc.Config) > 0 {
			d.H2("Configuration des machines")
			var cr [][]string
			for _, c := range doc.Config {
				cr = append(cr, []string{c.Host, c.Platform, fmt.Sprintf("%d/100", c.Score), fmt.Sprint(c.Counts[confaudit.Fail])})
			}
			d.Table([]string{"Machine", "Système", "Score", "Contrôles en échec"}, cr, []float64{2, 1, 1, 1})
		}
		if len(doc.Limits) > 0 {
			d.H2("Limites")
			d.Bullets(doc.Limits)
		}
	case PDFNIS2:
		r := w.Conformity(conformite.NIS2)
		var rows [][]string
		for _, l := range r.Lines {
			rows = append(rows, []string{l.ID, l.Title, l.Status, strings.Join(l.Gaps, " ; ")})
		}
		d.H2("Mesures de l'article 21")
		d.Table([]string{"Mesure", "Intitulé", "État", "Ce qui manque"}, rows, []float64{0.6, 2.4, 0.8, 2.6})
		if reg, err := w.Register(); err == nil && len(reg.Incidents) > 0 {
			d.H2("Registre des incidents et échéances")
			var ir [][]string
			for _, in := range reg.Incidents {
				for _, dl := range nis2.Deadlines(in, now) {
					ir = append(ir, []string{in.Title, dl.Label, dl.State, dl.Detail})
				}
			}
			d.Table([]string{"Incident", "Déclaration", "État", "Détail"}, ir, []float64{1.6, 1.6, 0.8, 2})
		}
	case PDFGovernance:
		soa, err := gouvernance.BuildSoA(gouvernance.Inputs{Organisation: w.Org, Org: w.OrgReport(), Config: w.ConfigReports()})
		if err != nil {
			return nil, err
		}
		d.H2("Déclaration d'applicabilité (ISO/IEC 27001, annexe A)")
		var rows [][]string
		for _, l := range soa.Lines {
			app := "oui"
			if !l.Applicable {
				app = "non"
			}
			rows = append(rows, []string{l.ID, l.Label, app, l.State})
		}
		d.Table([]string{"Mesure", "Intitulé", "Applicable", "État"}, rows, []float64{0.6, 3, 0.8, 1})
		d.H2("Politique de sécurité (extrait)")
		for _, line := range strings.Split(gouvernance.PSSI(w.Org, w.OrgReport(), now), "\n") {
			line = strings.TrimSpace(strings.TrimLeft(line, "#*- "))
			if line != "" {
				d.P(line)
			}
		}
	}
	return d.Bytes(), nil
}

func mustJSON(v any) []byte { b, _ := json.Marshal(v); return b }

// SavePDF builds, seals (Ed25519, console key) and stores a PDF report;
// it returns its file name.
func (w *Workspace) SavePDF(kind string, now time.Time) (string, []byte, error) {
	b, err := w.BuildPDF(kind, now)
	if err != nil {
		return "", nil, err
	}
	name := "rapport-" + kind + "-" + now.UTC().Format("20060102-150405") + ".pdf"
	if err := writeAtomic(w.path("reports", name), b); err != nil {
		return "", nil, err
	}
	seal := cabinet.SealBytes(b, w.key, now)
	sb, _ := json.MarshalIndent(seal, "", "  ")
	if err := writeAtomic(w.path("reports", name+".seal.json"), sb); err != nil {
		return "", nil, err
	}
	return name, b, nil
}

func (s *Server) reportPDF(w http.ResponseWriter, r *http.Request) {
	var in struct{ Kind string }
	if err := readJSON(r, 1024, &in); err != nil {
		fail(w, http.StatusBadRequest, "requête invalide : {\"Kind\": \"direction|audit|nis2|governance\"}")
		return
	}
	if !s.busy.TryLock() {
		fail(w, http.StatusTooManyRequests, "une génération est déjà en cours")
		return
	}
	defer s.busy.Unlock()
	s.act(w, r, "report.pdf", map[string]string{"kind": in.Kind}, func() (any, error) {
		now := s.cfg.Now()
		name, b, err := s.w.SavePDF(in.Kind, now)
		if err != nil {
			return nil, err
		}
		res := map[string]any{"name": name, "bytes": len(b)}
		if st, err := s.stampReport(r.Context(), name, b); err != nil {
			res["timestamp_error"] = err.Error()
		} else if st != "" {
			res["timestamp"] = st
		}
		return res, nil
	})
}

var reportNameRE = regexp.MustCompile(`^rapport-[a-z0-9]+-[0-9]{8}-[0-9]{6}\.pdf$`)

func (s *Server) reportPDFGet(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if !reportNameRE.MatchString(name) {
		fail(w, http.StatusBadRequest, "nom de rapport invalide")
		return
	}
	b, err := os.ReadFile(s.w.path("reports", name)) // #nosec G304 -- a validated name in the workspace
	if err != nil {
		fail(w, http.StatusNotFound, "rapport introuvable")
		return
	}
	w.Header().Set("Content-Type", "application/pdf")
	w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
	_, _ = w.Write(b)
}

// MonthlyReport builds the management report of the month once (from the
// first day of the month), seals it and tells the people on the
// channels it is ready (E9). It returns the report name, "" when the month
// is already done.
func (w *Workspace) MonthlyReport(ctx context.Context, channels map[string]notify.Channel, now time.Time) (string, error) {
	month := now.UTC().Format("2006-01")
	marker := w.path("reports", "monthly-"+month+".done")
	if _, err := os.Stat(marker); err == nil {
		return "", nil
	}
	if err := w.Journal("ghost-console", "report.monthly", map[string]string{"month": month}); err != nil {
		return "", err
	}
	name, _, err := w.SavePDF(PDFDirection, now)
	if err != nil {
		return "", err
	}
	dir, _ := w.Direction(now)
	what := fmt.Sprintf("Le rapport mensuel de sécurité de %s est prêt : score %d/100, conformité NIS2 %d %%, %d constat(s) corrigé(s) en 30 jours.", w.Org, dir.Score, dir.NIS2, len(dir.Progress.Fixed))
	m := notify.Message{Alert: "monthly-" + month, Rule: "report.monthly", Title: what, Severity: "info", Org: w.Org, Count: 1, FirstSeen: now, LastSeen: now,
		Explain: notify.Plain{What: what, Consequence: "Il résume l'état de la sécurité et son évolution sur douze mois, en langage simple.",
			Action: "Le consulter dans la console (Rapports, " + name + ").", Urgency: "à votre convenance"}}
	var errs []error
	for _, ch := range channels {
		if err := ch.Send(ctx, m); err != nil {
			errs = append(errs, err)
		}
	}
	if err := writeAtomic(marker, []byte(name)); err != nil {
		return name, err
	}
	return name, errors.Join(errs...)
}

// WatchReports records a snapshot every hour and builds the monthly
// report (unless disabled) until ctx ends.
func (w *Workspace) WatchReports(ctx context.Context, channels map[string]notify.Channel, monthly bool, now func() time.Time, warn func(error)) {
	t := time.NewTicker(time.Hour)
	defer t.Stop()
	for {
		if _, err := w.TakeSnapshot(now()); err != nil && warn != nil {
			warn(err)
		}
		if monthly {
			if _, err := w.MonthlyReport(ctx, channels, now()); err != nil && warn != nil {
				warn(err)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}
