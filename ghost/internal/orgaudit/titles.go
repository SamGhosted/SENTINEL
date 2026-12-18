// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package orgaudit

// titles are the short statements of each control, used as finding and
// report titles (the question itself stays in the questionnaire).
var titles = map[string]string{ // #nosec G101 -- not a credential: a label, a probe pattern or a file path
	"ORG-GOV-POLICY":      "Politique de sécurité écrite, approuvée et revue",
	"ORG-GOV-ROLES":       "Responsable de la sécurité nommé, avec moyens",
	"ORG-GOV-RISK":        "Analyse de risques à jour",
	"ORG-GOV-SUPPLIERS":   "Clauses de sécurité dans les contrats des prestataires",
	"ORG-GOV-PRIVACY":     "Registre RGPD tenu et référent désigné",
	"ORG-ASSET-INVENTORY": "Inventaire à jour des actifs avec propriétaires",
	"ORG-ASSET-CLASSIFY":  "Classification des informations",
	"ORG-ASSET-SHADOW":    "Usage encadré des services cloud",
	"ORG-HR-AWARENESS":    "Sensibilisation annuelle de tous les collaborateurs",
	"ORG-HR-ONOFF":        "Retrait des droits le jour du départ",
	"ORG-HR-CHARTER":      "Charte informatique signée",
	"ORG-IAM-MFA":         "Authentification multifacteur sur la messagerie, les accès distants et l'administration",
	"ORG-IAM-PRIV":        "Comptes d'administration dédiés",
	"ORG-IAM-REVIEW":      "Revue annuelle des droits d'accès",
	"ORG-IAM-PASSWORD":    "Politique de mots de passe outillée",
	"ORG-OPS-PATCH":       "Correctifs de sécurité appliqués dans des délais définis",
	"ORG-OPS-OBSOLETE":    "Systèmes obsolètes recensés et isolés",
	"ORG-OPS-ANTIMALWARE": "Protection contre les logiciels malveillants supervisée",
	"ORG-OPS-CHANGE":      "Changements en production tracés et validés",
	"ORG-OPS-HARDEN":      "Configurations de référence (durcissement)",
	"ORG-NET-SEGMENT":     "Réseau cloisonné",
	"ORG-NET-REMOTE":      "Accès distants par VPN avec MFA, aucune administration exposée",
	"ORG-NET-WIFI":        "Wi-Fi interne protégé et séparé des invités",
	"ORG-DATA-BACKUP":     "Sauvegardes hors ligne et restauration testée",
	"ORG-DATA-CRYPTO":     "Chiffrement des portables et supports amovibles",
	"ORG-LOG-CENTRAL":     "Journaux centralisés, conservés et consultés",
	"ORG-INC-PLAN":        "Procédure de gestion d'incident écrite et exercée",
	"ORG-INC-REPORT":      "Signalement des incidents connu des collaborateurs",
	"ORG-BCP-PLAN":        "Plan de continuité et de reprise testé",
	"ORG-PHYS-ACCESS":     "Accès restreint aux locaux techniques",
	"ORG-DEV-SECURE":      "Pratiques de développement sécurisé",
}

func init() {
	for i := range questions {
		questions[i].Title = titles[questions[i].ID]
	}
}
