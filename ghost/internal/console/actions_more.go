// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package console

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// Actions that bring to the console what was only reachable from the
// terminal: the evaluation of a website on the Internet (ghostd engage),
// the live reading of identities (adlive, cloudlive), and the analyses of a
// file the auditor holds (API description, equipment configuration,
// architecture diagram). Same rules as every action: fixed program,
// validated parameters, journaled before it runs.

var reDomain = `^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$`

// siteFile is the engagement file of a website, under ghostd's data.
func siteFile(a ActionEnv, domain string) (string, error) {
	if !regexp.MustCompile(reDomain).MatchString(domain) {
		return "", errors.New("nom de domaine refusé")
	}
	dir := filepath.Join(a.Data, "sites")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	return filepath.Join(dir, domain+".json"), nil
}

// consoleWording replaces the terminal hints of a program's output by the
// console's buttons.
var consoleWording = strings.NewReplacer(
	"Puis lancez :  ghostd engage verify -in ", "Puis, dans la console : « Site en ligne : vérifier la preuve » (fichier ",
	"Lancez :  ghostd engage run -in ", "Ensuite, dans la console : « Site en ligne : évaluer » (fichier ",
	"ghostd engage verify", "« Site en ligne : vérifier la preuve »",
)

func toConsoleWording(s string) string {
	out := consoleWording.Replace(s)
	// close the parenthesis opened above
	lines := strings.Split(out, "\n")
	for i, l := range lines {
		if strings.Contains(l, "« Site en ligne : ") && strings.Contains(l, "(fichier ") && !strings.HasSuffix(l, ")") {
			lines[i] = l + ")"
		}
	}
	return strings.Join(lines, "\n")
}

func readJobFile(env ActionEnv, name string) string {
	raw, err := os.ReadFile(filepath.Join(env.JobDir, name)) // #nosec G304 -- the job's own output
	if err != nil {
		return ""
	}
	return clipText(string(raw), 256<<10)
}

// identityText turns an identity graph written by the job into the plain
// French reading of idgraph.
func identityText(s *Server, env ActionEnv, graph string) string {
	if s.cfg.Assistant.Runner == nil {
		return ""
	}
	out, errb, code, err := s.cfg.Assistant.Runner.Run(context.Background(), "ghostd", []string{"idgraph", "-in", filepath.Join(env.JobDir, graph), "-format", "text"}, env.JobDir)
	if err != nil || code != 0 {
		return "lecture du graphe impossible : " + strings.TrimSpace(string(errb))
	}
	return clipText(string(out), 256<<10)
}

var platforms = `^(mikrotik|pfsense|cisco-ios|fortigate|nginx|postgresql)$`

func init() {
	Actions = append(Actions,
		Action{ID: "site.open", Title: "Site en ligne : ouvrir l'évaluation", Role: RoleAnalyst,
			Explain: "Évaluer un site web public (niveau 2, lecture seule). GHOST donne un jeton à publier sur le site (enregistrement DNS ou fichier /.well-known) : c'est la preuve que le site est à vous ou que son propriétaire vous autorise. Rien n'est envoyé au site à cette étape. Relancer cette action réaffiche le jeton.",
			Params: []Param{pm("domain", "Domaine du site", "text", reDomain, "ex. boutique.exemple.fr"),
				pm("confirm", "Je confirme que ce site m'appartient ou que son propriétaire m'a autorisé par écrit à l'évaluer", "bool", reYes, "")},
			build: func(a ActionEnv, p map[string]string) (string, []string, error) {
				if p["confirm"] != "oui" {
					return "", nil, errors.New("l'évaluation d'un site demande la confirmation de l'autorisation")
				}
				f, err := siteFile(a, p["domain"])
				if err != nil {
					return "", nil, err
				}
				if _, err := os.Stat(f); err == nil {
					return "ghostd", base("engage", "show", "-in", f), nil
				}
				return "ghostd", base("engage", "init", "-domain", p["domain"], "-operator", a.User, "-out", f), nil
			},
			after: func(_ *Server, _ ActionEnv, j *Job) { j.Output = toConsoleWording(j.Output) }},
		Action{ID: "site.verify", Title: "Site en ligne : vérifier la preuve", Role: RoleAnalyst, Network: true,
			Explain: "Cherche le jeton publié (DNS d'abord, puis le fichier https://SITE/.well-known/ghost-verification). La propagation DNS peut prendre jusqu'à une heure. La preuve a une durée de validité : revérifiez-la si l'évaluation la dit expirée.",
			Params:  []Param{pm("domain", "Domaine du site", "text", reDomain, "ex. boutique.exemple.fr")},
			build: func(a ActionEnv, p map[string]string) (string, []string, error) {
				f, err := siteFile(a, p["domain"])
				if err != nil {
					return "", nil, err
				}
				if _, err := os.Stat(f); err != nil {
					return "", nil, errors.New("aucune évaluation ouverte pour ce site : lancez d'abord « Site en ligne : ouvrir l'évaluation »")
				}
				return "ghostd", base("engage", "verify", "-in", f), nil
			},
			after: func(_ *Server, _ ActionEnv, j *Job) { j.Output = toConsoleWording(j.Output) }},
		Action{ID: "site.run", Title: "Site en ligne : évaluer", Role: RoleAnalyst, Network: true,
			Explain: "Une fois la preuve vérifiée : services exposés du site (ports 80 et 443), versions, certificat et faiblesses connues, en lecture seule. Les constats sont versés dans Résultats ; le rapport complet s'affiche dans la sortie.",
			Params:  []Param{pm("domain", "Domaine du site", "text", reDomain, "ex. boutique.exemple.fr")},
			build: func(a ActionEnv, p map[string]string) (string, []string, error) {
				f, err := siteFile(a, p["domain"])
				if err != nil {
					return "", nil, err
				}
				if _, err := os.Stat(f); err != nil {
					return "", nil, errors.New("aucune évaluation ouverte pour ce site : lancez d'abord « Site en ligne : ouvrir l'évaluation »")
				}
				return "ghostd", base("engage", "run", "-in", f, "-data", filepath.Join(a.Data, "sites", "journal"),
					"-out", filepath.Join(a.JobDir, "rapport.md"), "-json", filepath.Join(a.JobDir, "assess.json")), nil
			},
			after: func(s *Server, env ActionEnv, j *Job) {
				j.Output = toConsoleWording(j.Output)
				if j.State != "réussi" {
					return
				}
				if msg, err := s.w.importAssess(filepath.Join(env.JobDir, "assess.json")); err == nil {
					j.Imported = msg
				} else {
					j.Imported = "résultat non versé : " + err.Error()
				}
				if r := readJobFile(env, "rapport.md"); r != "" {
					j.Output += "\n\n" + r
				}
			}},
		Action{ID: "identity.ad", Title: "Lire l'annuaire Active Directory", Role: RoleAnalyst,
			Explain: "Lecture seule, en LDAPS, avec un compte de lecture confié au coffre : comptes, groupes, délégations et chemins vers les comptes à privilèges. Le résultat s'affiche en français dans la sortie.",
			Params: []Param{pm("credential", "Accès du coffre (compte de lecture)", "text", reID, "ex. ad-ro"),
				pm("addr", "Contrôleur de domaine", "text", `^[A-Za-z0-9.-]+:636$`, "ex. dc1.lab.local:636"),
				pm("base", "DN de base", "text", `^(DC=[A-Za-z0-9-]+,)*DC=[A-Za-z0-9-]+$`, "ex. DC=lab,DC=local")},
			build: func(a ActionEnv, p map[string]string) (string, []string, error) {
				return "ghostd", base("adlive", "-data", a.Data, "-credential", p["credential"], "-addr", p["addr"], "-base", p["base"],
					"-operator", a.User, "-format", "graph", "-out", filepath.Join(a.JobDir, "graph.json")), nil
			},
			after: func(s *Server, env ActionEnv, j *Job) {
				if j.State == "réussi" {
					j.Output = strings.TrimSpace(j.Output + "\n\n" + identityText(s, env, "graph.json"))
				}
			}},
		Action{ID: "identity.cloud", Title: "Lire les identités du cloud (Entra, Azure, AWS)", Role: RoleAnalyst, Network: true,
			Explain: "Lecture seule des comptes, rôles et droits. Entra et Azure : jeton de lecture confié au coffre. AWS : chargez la sortie de « aws iam get-account-authorization-details » (rien n'est demandé à AWS).",
			Params: []Param{pm("provider", "Fournisseur", "text", `^(entra|azure|aws)$`, "entra, azure ou aws"),
				pm("credential", "Accès du coffre (Entra, Azure)", "text", `^([A-Za-z0-9][A-Za-z0-9._@-]{0,79})?$`, "ex. entra-ro"),
				pm("scope", "Abonnement Azure ou compte AWS", "text", `^[A-Za-z0-9-]{0,64}$`, "facultatif pour Entra"),
				{Name: "awsin", Label: "AWS : fichier get-account-authorization-details", Kind: "optfile", Accept: ".json"}},
			build: func(a ActionEnv, p map[string]string) (string, []string, error) {
				args := base("cloudlive", "-data", a.Data, "-provider", p["provider"], "-operator", a.User, "-out", filepath.Join(a.JobDir, "cloud.json"))
				switch p["provider"] {
				case "aws":
					if p["awsin"] == "" || p["scope"] == "" {
						return "", nil, errors.New("pour AWS, indiquez le compte et chargez la sortie de get-account-authorization-details")
					}
					args = append(args, "-account", p["scope"], "-in", filepath.Join(a.JobDir, "awsin"))
				case "azure":
					if p["credential"] == "" || p["scope"] == "" {
						return "", nil, errors.New("pour Azure, indiquez l'accès du coffre et l'abonnement")
					}
					args = append(args, "-credential", p["credential"], "-subscription", p["scope"])
				default:
					if p["credential"] == "" {
						return "", nil, errors.New("pour Entra, indiquez l'accès du coffre")
					}
					args = append(args, "-credential", p["credential"])
				}
				return "ghostd", args, nil
			},
			after: func(s *Server, env ActionEnv, j *Job) {
				if j.State != "réussi" || s.cfg.Assistant.Runner == nil {
					return
				}
				_, errb, code, err := s.cfg.Assistant.Runner.Run(context.Background(), "ghostd",
					[]string{"idacquire", "-cloud", filepath.Join(env.JobDir, "cloud.json"), "-format", "json", "-out", filepath.Join(env.JobDir, "graph.json")}, env.JobDir)
				if err != nil || code != 0 {
					j.Output += "\nconversion impossible : " + strings.TrimSpace(string(errb))
					return
				}
				j.Output = strings.TrimSpace(j.Output + "\n\n" + identityText(s, env, "graph.json"))
			}},
		Action{ID: "apispec.read", Title: "Lire une description d'API (OpenAPI, Postman)", Role: RoleAnalyst,
			Explain: "Inventaire des routes, méthodes, authentification déclarée et points sensibles d'une API, à partir de son fichier de description. Rien n'est envoyé à l'API.",
			Params:  []Param{{Name: "spec", Label: "Fichier de description (JSON ou YAML)", Kind: "file", Accept: ".json,.yaml,.yml"}},
			build: func(a ActionEnv, _ map[string]string) (string, []string, error) {
				return "ghostd", base("apispec", "-in", filepath.Join(a.JobDir, "spec"), "-format", "text"), nil
			}},
		Action{ID: "config.import", Title: "Analyser la configuration d'un équipement", Role: RoleAnalyst,
			Explain: "Revue de configuration hors ligne d'un équipement (MikroTik, pfSense, Cisco IOS, FortiGate, nginx, PostgreSQL) à partir de son fichier exporté. Les constats sont versés dans Résultats › Conformité.",
			Params: []Param{pm("platform", "Type d'équipement", "text", platforms, "mikrotik, pfsense, cisco-ios, fortigate, nginx, postgresql"),
				pm("host", "Nom de l'équipement", "text", reID, "ex. pare-feu-siege"),
				{Name: "conf", Label: "Fichier de configuration", Kind: "file", Accept: "*"},
				{Name: "conf2", Label: "Second fichier (PostgreSQL : pg_hba.conf)", Kind: "optfile", Accept: "*"}},
			build: func(a ActionEnv, p map[string]string) (string, []string, error) {
				in := filepath.Join(a.JobDir, "conf")
				if p["conf2"] != "" {
					in += "," + filepath.Join(a.JobDir, "conf2")
				}
				return "ghostd", base("confimport", "-platform", p["platform"], "-host", p["host"], "-in", in, "-out", filepath.Join(a.JobDir, "export.json")), nil
			},
			after: func(s *Server, env ActionEnv, j *Job) {
				if j.State != "réussi" {
					return
				}
				raw, err := os.ReadFile(filepath.Join(env.JobDir, "export.json")) // #nosec G304 -- the job's own output
				if err != nil {
					j.Imported = "résultat non versé : " + err.Error()
					return
				}
				if msg, err := s.w.AddExport(raw); err == nil {
					j.Imported = msg
				} else {
					j.Imported = "résultat non versé : " + err.Error()
				}
			}},
		Action{ID: "arch.review", Title: "Revoir un schéma d'architecture", Role: RoleAnalyst,
			Explain: "Lit un schéma draw.io (export XML non compressé) et relève les faiblesses d'architecture : réseau à plat, flux non justifiés ou non chiffrés, administration exposée, points uniques de défaillance, absence de sauvegarde ou de journalisation. Le rapport s'affiche dans la sortie.",
			Params:  []Param{{Name: "drawio", Label: "Schéma draw.io (.drawio ou .xml)", Kind: "file", Accept: ".drawio,.xml"}},
			build: func(a ActionEnv, _ map[string]string) (string, []string, error) {
				return "ghostd", base("archaudit", "-drawio", filepath.Join(a.JobDir, "drawio"), "-org", a.Org, "-out", filepath.Join(a.JobDir, "rapport.md")), nil
			},
			after: func(_ *Server, env ActionEnv, j *Job) {
				if r := readJobFile(env, "rapport.md"); r != "" {
					j.Output = strings.TrimSpace(j.Output + "\n\n" + r)
				}
			}},
	)
	more := map[string]Brief{
		"site.open": {Target: "Le site {domain}", Scope: "Aucune connexion au site à cette étape",
			Effect: "Crée l'évaluation et donne le jeton à publier (DNS ou fichier /.well-known).", Risk: "aucun", RiskWhy: "Rien n'est envoyé au site.",
			Approval: "Votre confirmation d'autorisation, journalisée à votre nom.", Expect: "Le jeton et la marche à suivre ; étape suivante « Site en ligne : vérifier la preuve »."},
		"site.verify": {Target: "Le site {domain}", Scope: "Une requête DNS et, si besoin, une page /.well-known",
			Effect: "Cherche le jeton publié.", Risk: "aucun", RiskWhy: "Une seule lecture, comme un visiteur.",
			Approval: noApproval, Expect: "La preuve vérifiée et sa date d'expiration ; étape suivante « Site en ligne : évaluer »."},
		"site.run": {Target: "Le site {domain}", Scope: "Ses adresses publiques, ports 80 et 443, lecture seule",
			Effect: "Relève les services exposés, leurs versions, le certificat et les faiblesses connues. Refusé sans preuve valide.", Risk: "faible",
			RiskWhy:  "Quelques connexions, comme un navigateur ; elles peuvent apparaître dans les journaux du site ou de son hébergeur.",
			Approval: "La preuve de possession vérifiée. " + noApproval, Expect: "Les constats dans Résultats et le rapport complet dans la sortie."},
		"identity.ad": {Target: "L'annuaire {base}", Scope: "Contrôleur {addr}, LDAPS, compte de lecture {credential}",
			Effect: "Lit comptes, groupes et délégations ; ne modifie rien.", Risk: "faible", RiskWhy: "Une lecture LDAP comme celle d'un poste du domaine.",
			Approval: noApproval, Expect: "Les comptes à privilèges et les chemins qui y mènent, en français, dans la sortie."},
		"identity.cloud": {Target: "Les identités {provider}", Scope: "Lecture seule ({scope})",
			Effect: "Lit comptes, rôles et droits ; ne modifie rien.", Risk: "faible", RiskWhy: "Le jeton confié doit être en lecture seule.",
			Approval: noApproval, Expect: "Les comptes à privilèges et les droits excessifs dans la sortie."},
		"apispec.read": {Target: "Le fichier chargé", Scope: "Hors ligne", Effect: "Lit la description de l'API.", Risk: "aucun",
			RiskWhy: "Rien n'est envoyé à l'API.", Approval: noApproval, Expect: "L'inventaire des routes et des points sensibles dans la sortie."},
		"config.import": {Target: "L'équipement {host} ({platform})", Scope: "Hors ligne, fichier chargé", Effect: "Revoit la configuration exportée.",
			Risk: "aucun", RiskWhy: "L'équipement n'est pas contacté.", Approval: noApproval, Expect: "Les constats dans Résultats › Conformité."},
		"arch.review": {Target: "Le schéma chargé", Scope: "Hors ligne", Effect: "Relève les faiblesses d'architecture du schéma.", Risk: "aucun",
			RiskWhy: "Aucune machine n'est contactée.", Approval: noApproval, Expect: "Le rapport d'architecture dans la sortie."},
	}
	for id, b := range more {
		briefs[id] = b
	}
	for i := range Actions {
		for k := range Actions[i].Params {
			if Actions[i].Params[k].re == nil {
				Actions[i].Params[k].re = regexp.MustCompile(`^.*$`)
			}
		}
	}
}
