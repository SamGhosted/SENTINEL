// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package console

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/conformite"
	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/nis2"
	"github.com/SamGhosted/SENTINEL/ghost/internal/confaudit"
	"github.com/SamGhosted/SENTINEL/ghost/internal/finding"
)

type kv struct {
	Key   string `json:"key"`
	Count int    `json:"count"`
}

func topN(m map[string]int, n int) []kv {
	out := make([]kv, 0, len(m))
	for k, v := range m {
		out = append(out, kv{k, v})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		return out[i].Key < out[j].Key
	})
	if len(out) > n {
		out = out[:n]
	}
	return out
}

// Overview is everything the dashboard shows, from every module.
type Overview struct {
	Org string `json:"org"`
	// Sources says, for each kind of data, whether there is any and how
	// old it is, so that an empty page never reads as "all is well".
	Sources   []SourceState `json:"sources"`
	Generated time.Time     `json:"generated"`
	Score     int           `json:"score"` // 0..100, higher is better
	Risk      string        `json:"risk"`
	// Factors explain the score (B20): each part averaged into it, with
	// its value and its source; RiskWhy the reasons for the risk level.
	Factors  []Factor `json:"score_factors"`
	RiskWhy  []string `json:"risk_why"`
	Findings struct {
		Total    int               `json:"total"`
		BySev    map[string]int    `json:"by_severity"`
		ByEngine []kv              `json:"by_engine"`
		Top      []finding.Finding `json:"top"`
	} `json:"findings"`
	Config []struct {
		Host     string `json:"host"`
		Platform string `json:"platform"`
		Score    int    `json:"score"`
		Fail     int    `json:"fail"`
	} `json:"config"`
	Maturity *struct {
		Score   int  `json:"score"`
		Domains []kv `json:"domains"`
	} `json:"maturity"`
	Vulns struct {
		Total, High, KEV, Fixable int
		Hosts                     []kv `json:"hosts"`
		Updates                   []kv `json:"updates"`
	} `json:"vulns"`
	Conformity map[string]map[string]int `json:"conformity"`
	NIS2       struct {
		Incidents int              `json:"incidents"`
		Late      int              `json:"late"`
		Due       []map[string]any `json:"due"`
	} `json:"nis2"`
	Apicu struct {
		Agents     int   `json:"agents"`
		Online     int   `json:"online"`
		Events24h  int   `json:"events_24h"`
		Blocked24h int   `json:"blocked_24h"`
		ByLayer    []int `json:"by_layer"` // 8 counts, blocked in 24 h
		Timeline   []int `json:"timeline"` // 24 hourly counts, oldest first
		Sources    []kv  `json:"top_sources"`
		Rules      []kv  `json:"top_rules"`
	} `json:"apicu"`
	Domains []map[string]any `json:"domains"`
}

func avg(xs []int) (int, bool) {
	if len(xs) == 0 {
		return 0, false
	}
	t := 0
	for _, x := range xs {
		t += x
	}
	return t / len(xs), true
}

// Snapshot computes the overview.
func (w *Workspace) Snapshot(now time.Time) Overview {
	var o Overview
	o.Org, o.Generated = w.Org, now.UTC()
	o.Sources = w.sourceStates(now)
	o.Findings.BySev = map[string]int{}
	byEng := map[string]int{}
	// Counted once per weakness: repeated scans do not inflate the figures.
	var all []finding.Finding
	for _, m := range mergeFindings(w.Sets()) {
		all = append(all, m.Finding)
		o.Findings.BySev[string(m.Severity)]++
		byEng[m.Engine]++
	}
	finding.Sort(all)
	o.Findings.Total = len(all)
	// What to act on first: weaknesses with a fix (or not from the package
	// review) before those no one can fix yet, severity order kept.
	rank := map[finding.Severity]int{finding.High: 0, finding.Medium: 1, finding.Low: 2, finding.Info: 3}
	sort.SliceStable(all, func(i, j int) bool {
		a, b := all[i], all[j]
		if rank[a.Severity] != rank[b.Severity] {
			return rank[a.Severity] < rank[b.Severity]
		}
		ea, eb := strings.Contains(a.Title, "exploited in the wild"), strings.Contains(b.Title, "exploited in the wild")
		if ea != eb {
			return ea
		}
		return !strings.HasSuffix(a.Title, "(no fix yet)") && strings.HasSuffix(b.Title, "(no fix yet)")
	})
	o.Findings.ByEngine = topN(byEng, 10)
	if len(all) > 8 {
		all = all[:8]
	}
	o.Findings.Top = all
	var parts []int
	var confScores []int
	for _, r := range w.ConfigReports() {
		o.Config = append(o.Config, struct {
			Host     string `json:"host"`
			Platform string `json:"platform"`
			Score    int    `json:"score"`
			Fail     int    `json:"fail"`
		}{r.Host, r.Platform, r.Score, r.Counts[confaudit.Fail]})
		confScores = append(confScores, r.Score)
	}
	if a, ok := avg(confScores); ok {
		parts = append(parts, a)
		o.Factors = append(o.Factors, Factor{Name: "Configuration des machines", Value: a, Source: "revue de configuration (confaudit)",
			Detail: fmt.Sprintf("moyenne des scores de %d machine(s) : part des contrôles réussis", len(confScores))})
	}
	if org := w.OrgReport(); org != nil {
		m := &struct {
			Score   int  `json:"score"`
			Domains []kv `json:"domains"`
		}{Score: org.Score}
		for _, d := range org.Domains {
			m.Domains = append(m.Domains, kv{d.Domain, d.Score})
		}
		o.Maturity = m
		parts = append(parts, org.Score)
		o.Factors = append(o.Factors, Factor{Name: "Maturité organisationnelle", Value: org.Score, Source: "questionnaire organisationnel (orgaudit)",
			Detail: fmt.Sprintf("réponses pondérées sur %d domaine(s)", len(org.Domains))})
	}
	upd := map[string]int{}
	for _, r := range w.VulnReports() {
		o.Vulns.Hosts = append(o.Vulns.Hosts, kv{r.Host, len(r.Vulns)})
		o.Vulns.Total += len(r.Vulns)
		o.Vulns.Fixable += r.FixableNow
		o.Vulns.KEV += r.KEVCount
		for _, v := range r.Vulns {
			if v.Severity == "high" {
				o.Vulns.High++
			}
			if v.Fixed != "" {
				upd[v.Package+" → "+v.Fixed]++
			}
		}
	}
	o.Vulns.Updates = topN(upd, 8)
	if o.Vulns.Total > 0 {
		v := 100 - o.Vulns.KEV*20 - len(o.Vulns.Updates)*4
		if v < 0 {
			v = 0
		}
		parts = append(parts, v)
		o.Factors = append(o.Factors, Factor{Name: "Vulnérabilités", Value: v, Source: "inventaire des paquets et bases de vulnérabilités (vuln, KEV)",
			Detail: fmt.Sprintf("100 − 20 par vulnérabilité exploitée (KEV : %d) − 4 par mise à jour à appliquer (%d)", o.Vulns.KEV, len(o.Vulns.Updates))})
	}
	o.Conformity = map[string]map[string]int{}
	for _, fw := range []string{conformite.NIS2, conformite.Insurance} {
		r := w.Conformity(fw)
		o.Conformity[fw] = r.Counts
		total := len(r.Lines) - r.Counts[conformite.NotAssessed]
		if total > 0 && fw == conformite.NIS2 {
			nv := (100*r.Counts[conformite.Covered] + 50*r.Counts[conformite.Partial]) / total
			parts = append(parts, nv)
			o.Factors = append(o.Factors, Factor{Name: "Mesures NIS2 article 21", Value: nv, Source: "conformité (conformite)",
				Detail: fmt.Sprintf("%d couvertes (100), %d partielles (50) sur %d évaluées", r.Counts[conformite.Covered], r.Counts[conformite.Partial], total)})
		}
	}
	if reg, err := w.Register(); err == nil {
		o.NIS2.Incidents = len(reg.Incidents)
		for _, in := range reg.Incidents {
			for _, d := range nis2.Deadlines(in, now) {
				if d.State == "late" {
					o.NIS2.Late++
				}
				if d.State == "late" || d.State == "due" {
					o.NIS2.Due = append(o.NIS2.Due, map[string]any{"incident": in.ID, "title": in.Title, "report": d.Label, "due": d.Due, "state": d.State})
				}
			}
		}
	}
	agents := w.Agents(now)
	o.Apicu.Agents = len(agents)
	o.Apicu.ByLayer = make([]int, 8)
	o.Apicu.Timeline = make([]int, 24)
	srcs, rules := map[string]int{}, map[string]int{}
	for _, a := range agents {
		if a.Online {
			o.Apicu.Online++
		}
	}
	for _, e := range w.ApicuEvents(20000) {
		age := now.Sub(e.Time)
		if age < 0 || age >= 24*time.Hour {
			continue
		}
		o.Apicu.Events24h++
		o.Apicu.Timeline[23-int(age/time.Hour)]++
		if e.Action == "blocked" {
			o.Apicu.Blocked24h++
			if e.Level >= 1 && e.Level <= 8 {
				o.Apicu.ByLayer[e.Level-1]++
			}
			srcs[e.Client]++
			rules[e.Rule]++
		}
	}
	o.Apicu.Sources, o.Apicu.Rules = topN(srcs, 6), topN(rules, 6)
	for _, d := range w.DomainReports() {
		issues := 0
		for _, c := range d.Checks {
			if c.Level == "high" || c.Level == "medium" {
				issues++
			}
		}
		o.Domains = append(o.Domains, map[string]any{"domain": d.Domain, "email_ok": d.EmailOK, "issues": issues, "lookalikes": len(d.Lookalikes)})
	}
	if s, ok := avg(parts); ok {
		o.Score = s
	}
	high := o.Findings.BySev["high"]
	if o.Factors == nil {
		o.Factors = []Factor{}
	}
	o.RiskWhy = []string{}
	if high > 0 {
		o.RiskWhy = append(o.RiskWhy, fmt.Sprintf("%d constat(s) de gravité élevée", high))
	}
	if o.Vulns.KEV > 0 {
		o.RiskWhy = append(o.RiskWhy, fmt.Sprintf("%d vulnérabilité(s) exploitée(s) dans la nature (KEV)", o.Vulns.KEV))
	}
	if o.NIS2.Late > 0 {
		o.RiskWhy = append(o.RiskWhy, fmt.Sprintf("%d déclaration(s) NIS2 en retard", o.NIS2.Late))
	}
	if m := o.Findings.BySev["medium"]; m > 0 {
		o.RiskWhy = append(o.RiskWhy, fmt.Sprintf("%d constat(s) de gravité moyenne", m))
	}
	switch {
	case o.Findings.Total == 0 && len(parts) == 0:
		o.Risk = "Non évalué"
	case high >= 3 || o.Vulns.KEV > 0 || o.NIS2.Late > 0:
		o.Risk = "Élevé"
	case high >= 1:
		o.Risk = "Significatif"
	case o.Findings.BySev["medium"] > 0:
		o.Risk = "Modéré"
	default:
		o.Risk = "Faible"
	}
	return o
}

// Factor is one part of a score and where it comes from (B20).
type Factor struct {
	Name   string `json:"name"`
	Value  int    `json:"value"`
	Source string `json:"source"`
	Detail string `json:"detail"`
}
