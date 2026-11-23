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

// Frameworks.
const (
	NIS2      = "nis2"
	Insurance = "assurance"
)

// Requirements returns a framework's items.
func Requirements(framework string) []Requirement {
	switch framework {
	case NIS2:
		return nis2
	case Insurance:
		return insurance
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
