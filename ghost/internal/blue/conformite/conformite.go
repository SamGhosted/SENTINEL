// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

// Package conformite maps GHOST's assessments onto what a European SME is
// asked for (docs/ghost/BLUE-CONFORMITE.md):
//   - the ten cybersecurity risk-management measures of NIS2 article 21(2);
//   - the controls cyber insurers commonly require before covering a company.
//
// It reuses the organisational review (orgaudit) and the configuration
// review (confaudit): each requirement is "covered", "partial", "gap" or
// "not assessed", with the answers and checks that support it. It is an aid
// to prepare an audit or an insurance questionnaire, not a certification.
package conformite

import (
	"sort"

	"github.com/SamGhosted/SENTINEL/ghost/internal/confaudit"
	"github.com/SamGhosted/SENTINEL/ghost/internal/orgaudit"
)

// Requirement is one item of a framework.
type Requirement struct {
	ID        string   // e.g. NIS2-21-2-a
	Title     string   // French
	Questions []string // orgaudit question IDs
	Domains   []string // confaudit domains supporting it (identity, network, logging, hardening, data, patching)
}

var nis2 = []Requirement{
	{"NIS2-21-2-a", "Politiques d'analyse des risques et de sécurité des systèmes d'information", []string{"ORG-GOV-POLICY", "ORG-GOV-RISK", "ORG-GOV-ROLES"}, nil},
	{"NIS2-21-2-b", "Gestion des incidents", []string{"ORG-INC-PLAN", "ORG-INC-REPORT", "ORG-LOG-CENTRAL"}, []string{"logging"}},
	{"NIS2-21-2-c", "Continuité des activités : sauvegardes, reprise après sinistre, gestion de crise", []string{"ORG-BCP-PLAN", "ORG-DATA-BACKUP"}, nil},
	{"NIS2-21-2-d", "Sécurité de la chaîne d'approvisionnement", []string{"ORG-GOV-SUPPLIERS", "ORG-ASSET-SHADOW"}, nil},
	{"NIS2-21-2-e", "Sécurité de l'acquisition, du développement et de la maintenance, y compris le traitement des vulnérabilités", []string{"ORG-OPS-PATCH", "ORG-OPS-OBSOLETE", "ORG-DEV-SECURE", "ORG-OPS-CHANGE", "ORG-OPS-HARDEN"}, []string{"patching", "hardening"}},
	{"NIS2-21-2-f", "Évaluation de l'efficacité des mesures", []string{"ORG-IAM-REVIEW"}, nil},
	{"NIS2-21-2-g", "Cyberhygiène de base et formation", []string{"ORG-HR-AWARENESS", "ORG-HR-CHARTER", "ORG-OPS-ANTIMALWARE", "ORG-IAM-PASSWORD"}, nil},
	{"NIS2-21-2-h", "Cryptographie et chiffrement", []string{"ORG-DATA-CRYPTO", "ORG-ASSET-CLASSIFY"}, []string{"data"}},
	{"NIS2-21-2-i", "Sécurité des ressources humaines, contrôle d'accès et gestion des actifs", []string{"ORG-HR-ONOFF", "ORG-IAM-PRIV", "ORG-ASSET-INVENTORY", "ORG-PHYS-ACCESS"}, []string{"identity"}},
	{"NIS2-21-2-j", "Authentification multifacteur et communications sécurisées", []string{"ORG-IAM-MFA", "ORG-NET-REMOTE"}, []string{"network"}},
}

// NIST CSF 2.0: the six functions, by category (B33).
var csf = []Requirement{
	{"CSF-GV.PO", "Gouverner : politique de cybersécurité établie et communiquée", []string{"ORG-GOV-POLICY", "ORG-HR-CHARTER"}, nil},
	{"CSF-GV.RM", "Gouverner : stratégie de gestion des risques", []string{"ORG-GOV-RISK"}, nil},
	{"CSF-GV.RR", "Gouverner : rôles et responsabilités", []string{"ORG-GOV-ROLES"}, nil},
	{"CSF-GV.SC", "Gouverner : risque de la chaîne d'approvisionnement", []string{"ORG-GOV-SUPPLIERS"}, nil},
	{"CSF-ID.AM", "Identifier : gestion des actifs", []string{"ORG-ASSET-INVENTORY", "ORG-ASSET-CLASSIFY", "ORG-ASSET-SHADOW"}, nil},
	{"CSF-ID.RA", "Identifier : évaluation des risques et des vulnérabilités", []string{"ORG-GOV-RISK", "ORG-OPS-OBSOLETE"}, []string{"patching"}},
	{"CSF-PR.AA", "Protéger : gestion des identités, authentification et contrôle d'accès", []string{"ORG-IAM-MFA", "ORG-IAM-PRIV", "ORG-IAM-PASSWORD", "ORG-IAM-REVIEW", "ORG-PHYS-ACCESS"}, []string{"identity"}},
	{"CSF-PR.AT", "Protéger : sensibilisation et formation", []string{"ORG-HR-AWARENESS"}, nil},
	{"CSF-PR.DS", "Protéger : sécurité des données", []string{"ORG-DATA-CRYPTO", "ORG-DATA-BACKUP"}, []string{"data"}},
	{"CSF-PR.PS", "Protéger : sécurité des plateformes", []string{"ORG-OPS-PATCH", "ORG-OPS-HARDEN", "ORG-OPS-CHANGE", "ORG-DEV-SECURE"}, []string{"hardening", "patching"}},
	{"CSF-PR.IR", "Protéger : résilience de l'infrastructure", []string{"ORG-NET-SEGMENT", "ORG-NET-REMOTE"}, []string{"network"}},
	{"CSF-DE.CM", "Détecter : surveillance continue", []string{"ORG-LOG-CENTRAL", "ORG-OPS-ANTIMALWARE"}, []string{"logging"}},
	{"CSF-RS.MA", "Répondre : gestion des incidents", []string{"ORG-INC-PLAN", "ORG-INC-REPORT"}, nil},
	{"CSF-RC.RP", "Rétablir : exécution du plan de reprise", []string{"ORG-BCP-PLAN", "ORG-DATA-BACKUP"}, nil},
}

// ISO/IEC 27001:2022, annex A, grouped by theme (B33). The detailed
// statement of applicability is gouvernance.BuildSoA.
var iso27001 = []Requirement{
	{"ISO-A.5.1", "Politiques de sécurité de l'information", []string{"ORG-GOV-POLICY"}, nil},
	{"ISO-A.5.2", "Rôles et responsabilités", []string{"ORG-GOV-ROLES"}, nil},
	{"ISO-A.5.9", "Inventaire des informations et des actifs", []string{"ORG-ASSET-INVENTORY", "ORG-ASSET-CLASSIFY"}, nil},
	{"ISO-A.5.15", "Contrôle d'accès et droits d'accès", []string{"ORG-IAM-PRIV", "ORG-IAM-REVIEW"}, []string{"identity"}},
	{"ISO-A.5.19", "Sécurité dans les relations avec les fournisseurs", []string{"ORG-GOV-SUPPLIERS"}, nil},
	{"ISO-A.5.24", "Planification et préparation de la gestion des incidents", []string{"ORG-INC-PLAN", "ORG-INC-REPORT"}, nil},
	{"ISO-A.5.30", "Préparation des TIC à la continuité d'activité", []string{"ORG-BCP-PLAN"}, nil},
	{"ISO-A.6.3", "Sensibilisation, enseignement et formation", []string{"ORG-HR-AWARENESS", "ORG-HR-CHARTER"}, nil},
	{"ISO-A.7.2", "Accès physique", []string{"ORG-PHYS-ACCESS"}, nil},
	{"ISO-A.8.5", "Authentification sécurisée", []string{"ORG-IAM-MFA", "ORG-IAM-PASSWORD"}, []string{"identity"}},
	{"ISO-A.8.8", "Gestion des vulnérabilités techniques", []string{"ORG-OPS-PATCH", "ORG-OPS-OBSOLETE"}, []string{"patching"}},
	{"ISO-A.8.9", "Gestion de la configuration", []string{"ORG-OPS-HARDEN", "ORG-OPS-CHANGE"}, []string{"hardening"}},
	{"ISO-A.8.13", "Sauvegarde des informations", []string{"ORG-DATA-BACKUP"}, nil},
	{"ISO-A.8.15", "Journalisation", []string{"ORG-LOG-CENTRAL"}, []string{"logging"}},
	{"ISO-A.8.20", "Sécurité des réseaux", []string{"ORG-NET-SEGMENT", "ORG-NET-REMOTE"}, []string{"network"}},
	{"ISO-A.8.24", "Utilisation de la cryptographie", []string{"ORG-DATA-CRYPTO"}, []string{"data"}},
	{"ISO-A.8.25", "Cycle de développement sécurisé", []string{"ORG-DEV-SECURE"}, nil},
}

// Controls commonly asked by cyber insurers (wording varies by insurer).
var insurance = []Requirement{
	{"ASSUR-MFA", "Double authentification sur la messagerie, les accès distants et les comptes d'administration", []string{"ORG-IAM-MFA", "ORG-NET-REMOTE"}, nil},
	{"ASSUR-BACKUP", "Sauvegardes hors ligne ou non modifiables, restauration testée", []string{"ORG-DATA-BACKUP"}, nil},
	{"ASSUR-EDR", "Protection des postes et serveurs supervisée (EDR ou antivirus géré)", []string{"ORG-OPS-ANTIMALWARE"}, nil},
	{"ASSUR-PATCH", "Correctifs de sécurité appliqués dans des délais définis, systèmes obsolètes isolés", []string{"ORG-OPS-PATCH", "ORG-OPS-OBSOLETE"}, []string{"patching"}},
	{"ASSUR-PRIV", "Comptes d'administration dédiés et maîtrisés", []string{"ORG-IAM-PRIV"}, []string{"identity"}},
	{"ASSUR-TRAINING", "Sensibilisation des collaborateurs à l'hameçonnage", []string{"ORG-HR-AWARENESS"}, nil},
	{"ASSUR-IR", "Plan de réponse aux incidents écrit et exercé", []string{"ORG-INC-PLAN"}, nil},
	{"ASSUR-LOG", "Journaux centralisés et surveillés", []string{"ORG-LOG-CENTRAL"}, []string{"logging"}},
	{"ASSUR-EMAIL", "Messagerie protégée (filtrage, SPF, DKIM, DMARC)", nil, []string{"email"}},
}

// DORA (Règlement UE 2022/2554 sur la résilience opérationnelle numérique du
// secteur financier). Les cinq piliers, rapprochés des mesures existantes.
var dora = []Requirement{
	{"DORA-ICT-RISK", "Cadre de gestion du risque lié aux TIC : gouvernance, politiques, identification des actifs", []string{"ORG-GOV-POLICY", "ORG-GOV-RISK", "ORG-GOV-ROLES", "ORG-ASSET-INVENTORY", "ORG-ASSET-CLASSIFY"}, []string{"identity", "hardening"}},
	{"DORA-PROTECT", "Protection et prévention : contrôle d'accès, MFA, chiffrement, segmentation, correctifs", []string{"ORG-IAM-MFA", "ORG-IAM-PRIV", "ORG-DATA-CRYPTO", "ORG-NET-SEGMENT", "ORG-OPS-PATCH"}, []string{"network", "data", "patching"}},
	{"DORA-DETECT", "Détection des anomalies et des incidents TIC", []string{"ORG-LOG-CENTRAL", "ORG-OPS-ANTIMALWARE"}, []string{"logging"}},
	{"DORA-INCIDENT", "Gestion, classification et notification des incidents majeurs liés aux TIC", []string{"ORG-INC-PLAN", "ORG-INC-REPORT"}, []string{"logging"}},
	{"DORA-CONTINUITY", "Politique de continuité et plans de réponse et de rétablissement ; tests", []string{"ORG-BCP-PLAN", "ORG-DATA-BACKUP"}, nil},
	{"DORA-TESTING", "Tests de résilience opérationnelle numérique (évaluations et tests d'intrusion)", []string{"ORG-IAM-REVIEW", "ORG-OPS-HARDEN"}, []string{"hardening"}},
	{"DORA-THIRDPARTY", "Gestion du risque lié aux prestataires TIC tiers", []string{"ORG-GOV-SUPPLIERS", "ORG-ASSET-SHADOW"}, nil},
}

// SOC 2 (critères des services de confiance de l'AICPA). GHOST couvre
// surtout la sécurité (Common Criteria) et la disponibilité ; la
// confidentialité est partiellement couverte.
var soc2 = []Requirement{
	{"SOC2-CC-GOV", "Environnement de contrôle et gouvernance (CC1) : rôles, responsabilités, politiques", []string{"ORG-GOV-POLICY", "ORG-GOV-ROLES"}, nil},
	{"SOC2-CC-RISK", "Évaluation des risques (CC3)", []string{"ORG-GOV-RISK"}, nil},
	{"SOC2-CC-MONITOR", "Activités de surveillance (CC4) : journaux, revue", []string{"ORG-LOG-CENTRAL", "ORG-IAM-REVIEW"}, []string{"logging"}},
	{"SOC2-CC-ACCESS", "Contrôles d'accès logiques (CC6) : authentification, MFA, moindre privilège, chiffrement", []string{"ORG-IAM-MFA", "ORG-IAM-PRIV", "ORG-IAM-PASSWORD", "ORG-DATA-CRYPTO"}, []string{"identity", "data"}},
	{"SOC2-CC-OPS", "Opérations (CC7) : détection, antimalware, gestion des vulnérabilités et des correctifs", []string{"ORG-OPS-ANTIMALWARE", "ORG-OPS-PATCH", "ORG-OPS-OBSOLETE"}, []string{"patching", "hardening"}},
	{"SOC2-CC-CHANGE", "Gestion des changements (CC8)", []string{"ORG-OPS-CHANGE", "ORG-DEV-SECURE"}, nil},
	{"SOC2-CC-INCIDENT", "Réponse aux incidents (CC7.3-7.5)", []string{"ORG-INC-PLAN", "ORG-INC-REPORT"}, nil},
	{"SOC2-AVAILABILITY", "Disponibilité (A1) : sauvegardes, continuité, reprise", []string{"ORG-BCP-PLAN", "ORG-DATA-BACKUP"}, nil},
	{"SOC2-CONFIDENTIALITY", "Confidentialité (C1) : classification et protection des données", []string{"ORG-ASSET-CLASSIFY", "ORG-DATA-CRYPTO"}, []string{"data"}},
}

// Frameworks.
const (
	NIS2      = "nis2"
	Insurance = "assurance"
	DORA      = "dora"
	SOC2      = "soc2"
	CSF       = "csf"      // NIST Cybersecurity Framework 2.0
	ISO27001  = "iso27001" // ISO/IEC 27001:2022, annex A themes
)

// Requirements returns a framework's items.
func Requirements(framework string) []Requirement {
	switch framework {
	case NIS2:
		return nis2
	case Insurance:
		return insurance
	case DORA:
		return dora
	case SOC2:
		return soc2
	case CSF:
		return csf
	case ISO27001:
		return iso27001
	}
	return nil
}

// Status of a requirement.
const (
	Covered     = "couvert"
	Partial     = "partiel"
	Gap         = "écart"
	NotAssessed = "non évalué"
)

// Line is the assessment of one requirement.
type Line struct {
	ID       string   `json:"id"`
	Title    string   `json:"title"`
	Status   string   `json:"status"`
	Evidence []string `json:"evidence"` // what supports it
	Gaps     []string `json:"gaps"`     // what is missing
}

// Result of a framework.
type Result struct {
	Framework string         `json:"framework"`
	Lines     []Line         `json:"lines"`
	Counts    map[string]int `json:"counts"`
}

// Evaluate assesses a framework from the organisational review (may be nil)
// and the configuration reviews (may be empty). Extra lets other checks
// (e.g. the e-mail domain check) report a domain as pass or fail.
func Evaluate(framework string, org *orgaudit.Report, conf []confaudit.Report, extra map[string]bool) Result {
	res := Result{Framework: framework, Counts: map[string]int{}}
	answers := map[string]orgaudit.Result{}
	if org != nil {
		for _, r := range org.Results {
			answers[r.ID] = r
		}
	}
	domPass, domFail := map[string]int{}, map[string][]string{}
	for _, r := range conf {
		for _, x := range r.Results {
			switch x.Status {
			case confaudit.Pass:
				domPass[x.Domain]++
			case confaudit.Fail:
				domFail[x.Domain] = append(domFail[x.Domain], r.Host+" : "+x.TitleFR)
			}
		}
	}
	for d, ok := range extra {
		if ok {
			domPass[d]++
		} else {
			domFail[d] = append(domFail[d], "contrôle "+d+" non conforme")
		}
	}
	for _, req := range Requirements(framework) {
		l := Line{ID: req.ID, Title: req.Title}
		good, bad, known := 0, 0, 0
		for _, q := range req.Questions {
			a, ok := answers[q]
			if !ok || a.Answer == orgaudit.Unknown {
				continue
			}
			if a.Answer == orgaudit.NA {
				continue
			}
			known++
			switch a.Answer {
			case orgaudit.Yes:
				good++
				ev := a.Title
				if a.Verified {
					ev += " (preuve : " + a.Evidence + ")"
				} else {
					ev += " (déclaré)"
				}
				l.Evidence = append(l.Evidence, ev)
			case orgaudit.Partial:
				bad++
				l.Gaps = append(l.Gaps, a.Title+" (partiel)")
			default:
				bad++
				l.Gaps = append(l.Gaps, a.Title)
			}
		}
		for _, d := range req.Domains {
			if n := domPass[d]; n > 0 && len(domFail[d]) == 0 {
				known++
				good++
				l.Evidence = append(l.Evidence, "configuration conforme ("+d+")")
			} else if len(domFail[d]) > 0 {
				known++
				bad++
				l.Gaps = append(l.Gaps, domFail[d]...)
			}
		}
		switch {
		case known == 0:
			l.Status = NotAssessed
		case bad == 0:
			l.Status = Covered
		case good == 0:
			l.Status = Gap
		default:
			l.Status = Partial
		}
		sort.Strings(l.Gaps)
		res.Lines = append(res.Lines, l)
		res.Counts[l.Status]++
	}
	return res
}
