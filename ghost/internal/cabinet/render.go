// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package cabinet

import (
	"bytes"
	"fmt"
	"html/template"
	"strings"

	"github.com/SamGhosted/SENTINEL/ghost/internal/finding"
)

var (
	sevFR  = map[finding.Severity]string{finding.High: "Élevée", finding.Medium: "Moyenne", finding.Low: "Faible", finding.Info: "Information"}
	confFR = map[finding.Confidence]string{finding.Confirmed: "Confirmée", finding.Probable: "Probable", finding.Theoretical: "Théorique"}
	engFR  = map[string]string{
		"confaudit": "Revue de configuration (référentiels CIS, ANSSI)",
		"orgaudit":  "Revue organisationnelle (ISO/IEC 27001:2022, guide d'hygiène ANSSI)",
		"hostaudit": "Inventaire en lecture seule des hôtes",
		"pkgvuln":   "Analyse authentifiée des vulnérabilités (paquets installés, versions corrigées publiées par la distribution)",
	}
	sevOrder  = []finding.Severity{finding.High, finding.Medium, finding.Low, finding.Info}
	confOrder = []finding.Confidence{finding.Confirmed, finding.Probable, finding.Theoretical}
)

func engineLabel(e string) string {
	if l, ok := engFR[e]; ok {
		return l
	}
	return "Contrôle technique automatisé (" + e + ")"
}

func md(s string) string {
	r := strings.NewReplacer("|", "\\|", "\n", " ", "<", "&lt;", ">", "&gt;")
	return r.Replace(s)
}

func (d Doc) topRisks(n int) []Item {
	var out []Item
	for _, it := range d.Items {
		if it.Severity == finding.High && len(out) < n {
			out = append(out, it)
		}
	}
	for _, it := range d.Items {
		if it.Severity == finding.Medium && len(out) < n {
			out = append(out, it)
		}
	}
	return out
}

// Markdown renders the report.
func (d Doc) Markdown() string {
	var b strings.Builder
	w := func(f string, a ...any) { fmt.Fprintf(&b, f, a...) }
	m := d.Mission
	w("# %s\n\n", md(m.Title))
	w("| | |\n|---|---|\n")
	w("| Client | %s |\n| Cabinet | %s |\n| Auditeurs | %s |\n| Destinataires | %s |\n", md(m.Client), md(m.Firm), md(strings.Join(m.Auditors, ", ")), md(strings.Join(m.Recipients, ", ")))
	w("| Période | du %s au %s |\n| Mandat | %s |\n| Version | %s — émise le %s |\n| Classification | %s |\n\n", m.Start, m.End, md(m.Mandate), md(m.Version), d.GeneratedAt.Format("2006-01-02"), md(m.Classification))

	w("## 1. Synthèse pour la direction\n\n")
	w("**Niveau de risque global : %s.** L'évaluation a relevé %d constat(s) : %d de gravité élevée, %d moyenne, %d faible et %d pour information.\n\n",
		d.Overall, len(d.Items), d.Counts[finding.High], d.Counts[finding.Medium], d.Counts[finding.Low], d.Counts[finding.Info])
	if top := d.topRisks(5); len(top) > 0 {
		w("Principaux risques :\n\n")
		for _, it := range top {
			line := it.TitleFR
			if it.Risk != "" {
				line += " — " + it.Risk
			}
			w("- **%s** %s\n", it.Ref, md(line))
		}
		w("\n")
	}
	for _, r := range d.Config {
		w("- Conformité de configuration de %s (%s) : %d/100.\n", md(r.Host), r.Platform, r.Score)
	}
	for _, r := range d.Org {
		w("- Maturité organisationnelle de %s : %d/100", md(r.Organisation), r.Score)
		var strong []string
		for _, ds := range r.Domains {
			if ds.Score >= 80 {
				strong = append(strong, ds.Domain)
			}
		}
		if len(strong) > 0 {
			w(" ; points forts : %s", strings.Join(strong, ", "))
		}
		w(".\n")
	}
	w("\nLe plan d'action (section 5) classe les corrections en trois priorités : P1 sous 30 jours, P2 sous 90 jours, P3 sous 6 mois.\n\n")

	w("## 2. Périmètre, objectifs et méthode\n\n")
	if len(m.Objectives) > 0 {
		w("Objectifs :\n\n")
		for _, o := range m.Objectives {
			w("- %s\n", md(o))
		}
		w("\n")
	}
	w("Périmètre autorisé par le mandat %s :\n\n", md(m.Mandate))
	for _, s := range m.Scope {
		w("- %s\n", md(s))
	}
	if len(m.Exclusions) > 0 {
		w("\nExclus du périmètre (non examinés) :\n\n")
		for _, s := range m.Exclusions {
			w("- %s\n", md(s))
		}
	}
	w("\nVolets réalisés :\n\n")
	for _, e := range d.Engines {
		w("- %s\n", engineLabel(e))
	}
	w("\nLes contrôles techniques sur les systèmes du client passent par le point de décision de GHOST et sont journalisés avant exécution dans un registre signé, vérifiable par le client. Les revues de configuration et organisationnelle analysent hors ligne les relevés et réponses fournis par le client, identifiés par leur empreinte SHA-256.\n\n")
	w("Échelle de gravité : élevée (exploitation probable avec impact important), moyenne, faible, information. Confiance : confirmée (démontrée par un test ou par la donnée), probable (déduite d'une configuration connue), théorique (possible, non vérifiée).\n\n")

	w("## 3. Matrice des risques\n\n| Gravité \\ Confiance | Confirmée | Probable | Théorique | Total |\n|---|---|---|---|---|\n")
	for _, s := range sevOrder {
		t := 0
		w("| %s |", sevFR[s])
		for _, c := range confOrder {
			v := d.Matrix[s][c]
			t += v
			w(" %d |", v)
		}
		w(" %d |\n", t)
	}
	w("\n")

	w("## 4. Constats détaillés\n\n")
	if len(d.Items) == 0 {
		w("Aucun constat.\n\n")
	}
	for _, it := range d.Items {
		w("### %s — %s\n\n", it.Ref, md(it.TitleFR))
		w("| | |\n|---|---|\n| Gravité | %s |\n| Confiance | %s |\n| Cible | `%s` |\n| Volet | %s |\n| Contrôle | `%s` |\n",
			sevFR[it.Severity], confFR[it.Confidence], it.Target, engineLabel(it.Engine), it.Rule)
		if it.Status != "" {
			w("| Suivi | %s |\n", it.Status)
		}
		w("| Priorité | %s (%s) |\n| Observé le | %s |\n| Preuve | `%s` (SHA-256 `%s`) |\n\n", it.Priority, it.Deadline, it.ObservedAt, it.Evidence.Ref, it.Evidence.SHA256)
		if it.Risk != "" {
			w("**Risque.** %s\n\n", md(it.Risk))
		}
		w("**Recommandation.** %s\n\n", md(it.Remediation))
		if len(it.Refs) > 0 {
			w("**Référence.** %s\n\n", md(strings.Join(it.Refs, " ; ")))
		}
	}

	w("## 5. Plan d'action\n\n| Réf. | Action | Priorité | Délai | Responsable | Statut |\n|---|---|---|---|---|---|\n")
	for _, it := range d.Items {
		if it.Priority == "—" {
			continue
		}
		w("| %s | %s | %s | %s | à désigner | à faire |\n", it.Ref, md(it.Remediation), it.Priority, it.Deadline)
	}
	w("\n")

	if r := d.Retest; r != nil {
		w("## 6. Contre-audit\n\n")
		w("Par rapport à l'évaluation précédente : %d constat(s) corrigé(s), %d persistant(s), %d nouveau(x), %d non revérifié(s).\n\n", len(r.Corrected), r.Persistent, r.New, len(r.Unverified))
		for _, it := range r.Corrected {
			w("- Corrigé : %s (`%s`, `%s`)\n", md(it.TitleFR), it.Rule, it.Target)
		}
		for _, it := range r.Unverified {
			w("- Non revérifié (volet non rejoué en entier) : %s (`%s`, `%s`)\n", md(it.TitleFR), it.Rule, it.Target)
		}
		w("\n")
	}

	w("## Annexe A — Limites de l'évaluation\n\n")
	for _, l := range d.Limits {
		w("- %s\n", md(l))
	}
	w("\n## Annexe B — Intégrité du rapport\n\nCe document est scellé par une signature Ed25519 (fichier `.seal.json` joint). Vérification : `ghostd cabinet verify -in RAPPORT -seal RAPPORT.seal.json -pub CLE.pem`. Chaque preuve citée renvoie, par son empreinte SHA-256, au rapport du moteur conservé dans le coffre de preuves et à l'entrée correspondante du registre d'audit.\n\n")
	w("## Annexe C — Validation\n\n| Rôle | Nom | Date | Visa |\n|---|---|---|---|\n")
	for _, a := range m.Auditors {
		w("| Auditeur | %s | | |\n", md(a))
	}
	w("| Relecture qualité | | | |\n| Client (réception) | | | |\n")
	return b.String()
}

// HTML renders the same content as a printable page (print to PDF from a
// browser or "chromium --headless --print-to-pdf").
func (d Doc) HTML() (string, error) {
	var buf bytes.Buffer
	err := page.Execute(&buf, d)
	return buf.String(), err
}

var page = template.Must(template.New("p").Funcs(template.FuncMap{
	"sev":   func(s finding.Severity) string { return sevFR[s] },
	"conf":  func(c finding.Confidence) string { return confFR[c] },
	"eng":   engineLabel,
	"join":  strings.Join,
	"sevs":  func() []finding.Severity { return sevOrder },
	"confs": func() []finding.Confidence { return confOrder },
	"cell":  func(d Doc, s finding.Severity, c finding.Confidence) int { return d.Matrix[s][c] },
	"top":   func(d Doc) []Item { return d.topRisks(5) },
	"count": func(d Doc, s string) int { return d.Counts[finding.Severity(s)] },
}).Parse(`<!doctype html><html lang="fr"><head><meta charset="utf-8"><title>{{.Mission.Title}} — {{.Mission.Client}}</title>
<style>
body{font:11pt/1.45 system-ui,sans-serif;color:#1a1a1a;max-width:900px;margin:2em auto;padding:0 1em}
h1{font-size:22pt;margin-bottom:.2em}h2{border-bottom:2px solid #333;padding-bottom:.2em;margin-top:2em;page-break-after:avoid}
h3{margin-top:1.6em;page-break-after:avoid}table{border-collapse:collapse;width:100%;margin:.6em 0}
td,th{border:1px solid #bbb;padding:.3em .5em;text-align:left;vertical-align:top}th{background:#f0f0f0}
.Élevée{background:#f8d7da}.Moyenne{background:#fff3cd}.Faible{background:#e2f0d9}.cover td:first-child{width:28%;font-weight:600}
code{font-size:9pt;word-break:break-all}.item{page-break-inside:avoid}.cls{color:#a00;font-weight:600}
@media print{body{margin:0}h2{page-break-before:always}h2.first{page-break-before:auto}}
</style></head><body>
<h1>{{.Mission.Title}}</h1><p class="cls">{{.Mission.Classification}}</p>
<table class="cover"><tr><td>Client</td><td>{{.Mission.Client}}</td></tr><tr><td>Cabinet</td><td>{{.Mission.Firm}}</td></tr>
<tr><td>Auditeurs</td><td>{{join .Mission.Auditors ", "}}</td></tr><tr><td>Destinataires</td><td>{{join .Mission.Recipients ", "}}</td></tr>
<tr><td>Période</td><td>du {{.Mission.Start}} au {{.Mission.End}}</td></tr><tr><td>Mandat</td><td>{{.Mission.Mandate}}</td></tr>
<tr><td>Version</td><td>{{.Mission.Version}} — émise le {{.GeneratedAt.Format "2006-01-02"}}</td></tr></table>
<h2 class="first">1. Synthèse pour la direction</h2>
<p><strong>Niveau de risque global : {{.Overall}}.</strong> {{len .Items}} constat(s) : {{count . "high"}} de gravité élevée, {{count . "medium"}} moyenne, {{count . "low"}} faible, {{count . "info"}} pour information.</p>
{{with top .}}<p>Principaux risques :</p><ul>{{range .}}<li><strong>{{.Ref}}</strong> {{.TitleFR}}{{if .Risk}} — {{.Risk}}{{end}}</li>{{end}}</ul>{{end}}
<ul>{{range .Config}}<li>Conformité de configuration de {{.Host}} ({{.Platform}}) : {{.Score}}/100.</li>{{end}}
{{range .Org}}<li>Maturité organisationnelle de {{.Organisation}} : {{.Score}}/100.</li>{{end}}</ul>
<p>Le plan d'action classe les corrections en trois priorités : P1 sous 30 jours, P2 sous 90 jours, P3 sous 6 mois.</p>
<h2>2. Périmètre, objectifs et méthode</h2>
{{with .Mission.Objectives}}<p>Objectifs :</p><ul>{{range .}}<li>{{.}}</li>{{end}}</ul>{{end}}
<p>Périmètre autorisé par le mandat {{.Mission.Mandate}} :</p><ul>{{range .Mission.Scope}}<li>{{.}}</li>{{end}}</ul>
{{with .Mission.Exclusions}}<p>Exclus du périmètre (non examinés) :</p><ul>{{range .}}<li>{{.}}</li>{{end}}</ul>{{end}}
<p>Volets réalisés :</p><ul>{{range .Engines}}<li>{{eng .}}</li>{{end}}</ul>
<p>Les contrôles techniques sur les systèmes du client passent par le point de décision de GHOST et sont journalisés avant exécution dans un registre signé, vérifiable par le client. Les revues de configuration et organisationnelle analysent hors ligne les relevés et réponses fournis par le client, identifiés par leur empreinte SHA-256.</p>
<h2>3. Matrice des risques</h2><table><tr><th>Gravité \ Confiance</th>{{range confs}}<th>{{conf .}}</th>{{end}}</tr>
{{$d := .}}{{range $s := sevs}}<tr><th class="{{sev $s}}">{{sev $s}}</th>{{range $c := confs}}<td>{{cell $d $s $c}}</td>{{end}}</tr>{{end}}</table>
<h2>4. Constats détaillés</h2>{{if not .Items}}<p>Aucun constat.</p>{{end}}
{{range .Items}}<div class="item"><h3>{{.Ref}} — {{.TitleFR}}</h3><table>
<tr><th>Gravité</th><td class="{{sev .Severity}}">{{sev .Severity}}</td></tr><tr><th>Confiance</th><td>{{conf .Confidence}}</td></tr>
<tr><th>Cible</th><td><code>{{.Target}}</code></td></tr><tr><th>Volet</th><td>{{eng .Engine}}</td></tr><tr><th>Contrôle</th><td><code>{{.Rule}}</code></td></tr>
{{if .Status}}<tr><th>Suivi</th><td>{{.Status}}</td></tr>{{end}}
<tr><th>Priorité</th><td>{{.Priority}} ({{.Deadline}})</td></tr><tr><th>Observé le</th><td>{{.ObservedAt}}</td></tr>
<tr><th>Preuve</th><td><code>{{.Evidence.Ref}}</code><br>SHA-256 <code>{{.Evidence.SHA256}}</code></td></tr></table>
{{if .Risk}}<p><strong>Risque.</strong> {{.Risk}}</p>{{end}}<p><strong>Recommandation.</strong> {{.Remediation}}</p>
{{with .Refs}}<p><strong>Référence.</strong> {{join . " ; "}}</p>{{end}}</div>{{end}}
<h2>5. Plan d'action</h2><table><tr><th>Réf.</th><th>Action</th><th>Priorité</th><th>Délai</th><th>Responsable</th><th>Statut</th></tr>
{{range .Items}}{{if ne .Priority "—"}}<tr><td>{{.Ref}}</td><td>{{.Remediation}}</td><td>{{.Priority}}</td><td>{{.Deadline}}</td><td>à désigner</td><td>à faire</td></tr>{{end}}{{end}}</table>
{{with .Retest}}<h2>6. Contre-audit</h2><p>{{len .Corrected}} corrigé(s), {{.Persistent}} persistant(s), {{.New}} nouveau(x), {{len .Unverified}} non revérifié(s).</p>
<ul>{{range .Corrected}}<li>Corrigé : {{.TitleFR}} (<code>{{.Rule}}</code>, <code>{{.Target}}</code>)</li>{{end}}
{{range .Unverified}}<li>Non revérifié : {{.TitleFR}} (<code>{{.Rule}}</code>, <code>{{.Target}}</code>)</li>{{end}}</ul>{{end}}
<h2>Annexe A — Limites de l'évaluation</h2><ul>{{range .Limits}}<li>{{.}}</li>{{end}}</ul>
<h2>Annexe B — Intégrité du rapport</h2><p>Document scellé par une signature Ed25519 (fichier <code>.seal.json</code> joint), vérifiable avec <code>ghostd cabinet verify</code>. Chaque preuve renvoie par son empreinte SHA-256 au rapport du moteur et au registre d'audit.</p>
<h2>Annexe C — Validation</h2><table><tr><th>Rôle</th><th>Nom</th><th>Date</th><th>Visa</th></tr>
{{range .Mission.Auditors}}<tr><td>Auditeur</td><td>{{.}}</td><td></td><td></td></tr>{{end}}
<tr><td>Relecture qualité</td><td></td><td></td><td></td></tr><tr><td>Client (réception)</td><td></td><td></td><td></td></tr></table>
</body></html>
`))
