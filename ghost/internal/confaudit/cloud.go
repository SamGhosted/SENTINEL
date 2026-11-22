package confaudit

import (
	"fmt"
	"strings"
)

const (
	refCISAWS   = "CIS Amazon Web Services Foundations Benchmark"
	refCISAzure = "CIS Microsoft Azure Foundations Benchmark"
	refSecNum   = "ANSSI — Recommandations pour un usage sécurisé du cloud (SecNumCloud, principes)"
)

// openToWorld lists the rules of a security-group or NSG export that allow
// the whole Internet on administration ports.
func openToWorld(d Data, path string, ports ...float64) (Status, string) {
	l, ok := d.List(path)
	if !ok {
		return Unknown, path + " not collected"
	}
	var bad []string
	for _, x := range l {
		m, _ := x.(map[string]any)
		src, _ := m["source"].(string)
		if src != "0.0.0.0/0" && src != "::/0" && src != "*" && src != "Internet" && src != "Any" {
			continue
		}
		from, _ := m["from_port"].(float64)
		to, _ := m["to_port"].(float64)
		proto, _ := m["protocol"].(string)
		all := proto == "-1" || proto == "*" || (from == 0 && to == 65535)
		for _, p := range ports {
			if all || (p >= from && p <= to) {
				bad = append(bad, fmt.Sprintf("%v: %v %g-%g from %s", m["name"], proto, from, to, src))
				break
			}
		}
	}
	if len(bad) == 0 {
		return Pass, fmt.Sprintf("%d rule(s), none open to the Internet on administration ports", len(l))
	}
	if len(bad) > 10 {
		bad = append(bad[:10], fmt.Sprintf("… (+%d)", len(bad)-10))
	}
	return Fail, strings.Join(bad, "; ")
}

func init() {
	const a = "aws"
	register(
		Check{ID: "AWS-ROOT-MFA", Platform: a, Domain: "identity", Level: Critical,
			Title: "Root account protected by MFA", TitleFR: "Compte racine AWS protégé par une double authentification",
			Refs:        []string{refCISAWS + " — Identity and Access Management"},
			Risk:        "Le compte racine peut tout faire, y compris supprimer l'ensemble du compte et des sauvegardes.",
			Remediation: "Activer une MFA matérielle sur le compte racine et ne plus l'utiliser au quotidien.",
			Eval:        func(d Data) (Status, string) { return boolIs(d, "iam.root_mfa", true) }},
		Check{ID: "AWS-ROOT-KEYS", Platform: a, Domain: "identity", Level: Critical,
			Title: "No access key for the root account", TitleFR: "Aucune clé d'accès programmatique pour le compte racine",
			Refs:        []string{refCISAWS + " — Identity and Access Management"},
			Risk:        "Une clé racine volée donne le contrôle total du compte, sans double authentification.",
			Remediation: "Supprimer les clés d'accès du compte racine.",
			Eval:        func(d Data) (Status, string) { return boolIs(d, "iam.root_access_keys", false) }},
		Check{ID: "AWS-USERS-MFA", Platform: a, Domain: "identity", Level: High,
			Title: "Every console user has MFA", TitleFR: "Tous les utilisateurs de la console ont une double authentification",
			Refs:        []string{refCISAWS + " — Identity and Access Management"},
			Risk:        "Un mot de passe volé suffit pour entrer dans le compte cloud.",
			Remediation: "Exiger la MFA pour tout utilisateur IAM avec mot de passe, ou passer par l'authentification unique (IAM Identity Center).",
			Eval:        func(d Data) (Status, string) { return listEmpty(d, "iam.console_users_without_mfa") }},
		Check{ID: "AWS-OLD-KEYS", Platform: a, Domain: "identity", Level: Medium,
			Title: "No access key older than 90 days", TitleFR: "Aucune clé d'accès de plus de 90 jours",
			Refs:        []string{refCISAWS + " — Identity and Access Management"},
			Risk:        "Une vieille clé a plus de chances d'avoir fuité (poste, dépôt de code) et reste valable.",
			Remediation: "Faire tourner les clés, ou mieux les remplacer par des rôles et des identifiants temporaires.",
			Eval:        func(d Data) (Status, string) { return listEmpty(d, "iam.access_keys_older_than_90d") }},
		Check{ID: "AWS-PASSWORD-POLICY", Platform: a, Domain: "identity", Level: Medium,
			Title: "IAM password policy minimum length at least 14", TitleFR: "Mots de passe IAM d'au moins 14 caractères",
			Refs:        []string{refCISAWS + " — Identity and Access Management"},
			Risk:        "Des mots de passe courts se devinent.",
			Remediation: "Stratégie de mot de passe du compte : longueur minimale 14, réutilisation interdite.",
			Eval:        func(d Data) (Status, string) { return numAtLeast(d, "iam.password_min_length", 14) }},
		Check{ID: "AWS-CLOUDTRAIL", Platform: a, Domain: "logging", Level: High,
			Title: "CloudTrail multi-region trail logging", TitleFR: "Journal de toutes les actions du compte (CloudTrail) actif dans toutes les régions",
			Refs:        []string{refCISAWS + " — Logging"},
			Risk:        "Sans ce journal, impossible de savoir ce qu'un intrus a fait dans le compte.",
			Remediation: "Créer une piste CloudTrail multirégion, avec validation des fichiers journaux, vers un compartiment protégé.",
			Eval:        func(d Data) (Status, string) { return boolIs(d, "logging.cloudtrail_multiregion_logging", true) }},
		Check{ID: "AWS-S3-PUBLIC-BLOCK", Platform: a, Domain: "data", Level: High,
			Title: "S3 public access blocked at account level", TitleFR: "Blocage de l'accès public aux stockages S3 au niveau du compte",
			Refs:        []string{refCISAWS + " — Storage"},
			Risk:        "Un compartiment ouvert par erreur expose des données à tout Internet.",
			Remediation: "Activer les quatre options « Block Public Access » au niveau du compte.",
			Eval:        func(d Data) (Status, string) { return boolIs(d, "s3.account_public_access_block", true) }},
		Check{ID: "AWS-S3-PUBLIC-BUCKETS", Platform: a, Domain: "data", Level: Critical,
			Title: "No public S3 bucket", TitleFR: "Aucun stockage S3 public",
			Refs:        []string{refCISAWS + " — Storage"},
			Risk:        "Les fichiers de ces compartiments sont lisibles par n'importe qui sur Internet.",
			Remediation: "Retirer l'accès public (politique, ACL) ; servir les contenus publics via CloudFront avec accès restreint.",
			Eval:        func(d Data) (Status, string) { return listEmpty(d, "s3.public_buckets") }},
		Check{ID: "AWS-SG-ADMIN-OPEN", Platform: a, Domain: "network", Level: Critical,
			Title: "No security group open to the Internet on SSH or RDP", TitleFR: "Aucun accès d'administration (SSH, RDP) ouvert à tout Internet",
			Refs:        []string{refCISAWS + " — Networking"},
			Risk:        "Les serveurs sont attaqués en permanence sur ces ports par des robots du monde entier.",
			Remediation: "Restreindre SSH et RDP à des adresses connues, ou passer par Session Manager ou un bastion.",
			Eval:        func(d Data) (Status, string) { return openToWorld(d, "network.security_group_rules", 22, 3389) }},
		Check{ID: "AWS-EBS-ENCRYPTION", Platform: a, Domain: "data", Level: Medium,
			Title: "EBS encryption by default", TitleFR: "Chiffrement par défaut des disques (EBS)",
			Refs:        []string{refCISAWS + " — Storage"},
			Risk:        "Des copies de disques non chiffrées peuvent exposer les données.",
			Remediation: "Activer le chiffrement EBS par défaut dans chaque région utilisée.",
			Eval:        func(d Data) (Status, string) { return boolIs(d, "ec2.ebs_encryption_by_default", true) }},
		Check{ID: "AWS-GUARDDUTY", Platform: a, Domain: "logging", Level: Medium,
			Title: "GuardDuty enabled", TitleFR: "Détection des menaces AWS (GuardDuty) activée",
			Refs:        []string{refCISAWS + " — Monitoring"},
			Risk:        "Des comportements anormaux du compte (clés volées, minage) ne sont pas détectés.",
			Remediation: "Activer GuardDuty dans les régions utilisées et envoyer ses alertes à l'équipe de sécurité (ou à GHOST Blue).",
			Eval:        func(d Data) (Status, string) { return boolIs(d, "monitoring.guardduty_enabled", true) }},
	)

	const z = "azure"
	register(
		Check{ID: "AZ-ADMIN-MFA", Platform: z, Domain: "identity", Level: Critical,
			Title: "MFA required for administrators", TitleFR: "Double authentification exigée des administrateurs Azure",
			Refs:        []string{refCISAzure + " — Identity"},
			Risk:        "Un mot de passe d'administrateur volé suffit pour prendre le contrôle de l'abonnement.",
			Remediation: "Stratégie d'accès conditionnel exigeant la MFA pour tous les rôles d'administration.",
			Eval:        func(d Data) (Status, string) { return listEmpty(d, "identity.admins_without_mfa") }},
		Check{ID: "AZ-OWNERS", Platform: z, Domain: "identity", Level: Medium,
			Title: "At most 3 subscription owners", TitleFR: "Peu de propriétaires de l'abonnement (3 au plus)",
			Refs:        []string{refCISAzure + " — Identity"},
			Risk:        "Chaque propriétaire peut tout modifier, y compris supprimer les ressources et les journaux.",
			Remediation: "Réduire les propriétaires ; utiliser des rôles plus restreints et PIM pour l'élévation temporaire.",
			Eval: func(d Data) (Status, string) {
				l, ok := d.List("identity.subscription_owners")
				if !ok {
					return Unknown, "identity.subscription_owners not collected"
				}
				if len(l) <= 3 {
					return Pass, strings.Join(Names(l, 10), ", ")
				}
				return Fail, fmt.Sprintf("%d: %s", len(l), strings.Join(Names(l, 10), ", "))
			}},
		Check{ID: "AZ-STORAGE-PUBLIC", Platform: z, Domain: "data", Level: High,
			Title: "No storage account allowing public blob access", TitleFR: "Aucun compte de stockage autorisant l'accès public",
			Refs:        []string{refCISAzure + " — Storage Accounts"},
			Risk:        "Des fichiers peuvent être exposés à tout Internet.",
			Remediation: "allowBlobPublicAccess = false sur chaque compte de stockage.",
			Eval:        func(d Data) (Status, string) { return listEmpty(d, "storage.public_blob_allowed") }},
		Check{ID: "AZ-STORAGE-TLS", Platform: z, Domain: "network", Level: Medium,
			Title: "Storage accounts require TLS 1.2 and HTTPS", TitleFR: "Stockage accessible seulement en HTTPS récent (TLS 1.2)",
			Refs:        []string{refCISAzure + " — Storage Accounts"},
			Risk:        "Des données peuvent transiter en clair ou avec un chiffrement dépassé.",
			Remediation: "supportsHttpsTrafficOnly = true et minimumTlsVersion = TLS1_2.",
			Eval:        func(d Data) (Status, string) { return listEmpty(d, "storage.weak_transport") }},
		Check{ID: "AZ-NSG-ADMIN-OPEN", Platform: z, Domain: "network", Level: Critical,
			Title: "No NSG rule open to the Internet on SSH or RDP", TitleFR: "Aucun accès d'administration (SSH, RDP) ouvert à tout Internet",
			Refs:        []string{refCISAzure + " — Networking"},
			Risk:        "Les machines sont attaquées en permanence sur ces ports.",
			Remediation: "Fermer ces ports à Internet ; utiliser Azure Bastion ou l'accès juste-à-temps.",
			Eval:        func(d Data) (Status, string) { return openToWorld(d, "network.nsg_rules", 22, 3389) }},
		Check{ID: "AZ-DEFENDER", Platform: z, Domain: "logging", Level: Medium,
			Title: "Defender for Cloud enabled on servers", TitleFR: "Protection Microsoft Defender for Cloud activée",
			Refs:        []string{refCISAzure + " — Microsoft Defender"},
			Risk:        "Les menaces visant les machines et les ressources ne sont pas détectées.",
			Remediation: "Activer au moins le plan Defender for Servers et les alertes par courriel.",
			Eval:        func(d Data) (Status, string) { return boolIs(d, "defender.servers_enabled", true) }},
		Check{ID: "AZ-ACTIVITY-LOG", Platform: z, Domain: "logging", Level: Medium,
			Title: "Activity log exported and retained", TitleFR: "Journal d'activité de l'abonnement conservé",
			Refs:        []string{refCISAzure + " — Logging and Monitoring", refSecNum},
			Risk:        "Sans conservation, les actions d'un intrus disparaissent au bout de 90 jours.",
			Remediation: "Paramètre de diagnostic de l'abonnement vers un espace Log Analytics ou un stockage protégé.",
			Eval:        func(d Data) (Status, string) { return boolIs(d, "logging.activity_log_exported", true) }},
		Check{ID: "AZ-KEYVAULT-PROTECTION", Platform: z, Domain: "data", Level: Medium,
			Title: "Key vaults with purge protection", TitleFR: "Coffres de clés protégés contre la suppression définitive",
			Refs:        []string{refCISAzure + " — Key Vault"},
			Risk:        "Un intrus pourrait détruire définitivement les clés et rendre les données illisibles.",
			Remediation: "Activer la suppression réversible et la protection contre la purge sur chaque coffre.",
			Eval:        func(d Data) (Status, string) { return listEmpty(d, "keyvault.without_purge_protection") }},
	)
}
