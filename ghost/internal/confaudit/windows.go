// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package confaudit

import (
	"fmt"
	"strings"
)

const (
	refADSec   = "ANSSI — Points de contrôle Active Directory"
	refADHyg   = "ANSSI — Recommandations de sécurité relatives à Active Directory"
	refCISWin  = "CIS Microsoft Windows Server Benchmark"
	refMSTier  = "Microsoft — Securing privileged access (tier model)"
	refHygiene = "ANSSI — Guide d'hygiène informatique"
)

func init() {
	const ad = "ad"
	register(
		Check{ID: "AD-PASSWORD-LENGTH", Platform: ad, Domain: "identity", Level: High,
			Title: "Domain password minimum length at least 12", TitleFR: "Mots de passe du domaine d'au moins 12 caractères",
			Refs:        []string{refADHyg, refCISWin + " — Account Policies"},
			Risk:        "Des mots de passe courts se devinent ou se cassent rapidement.",
			Remediation: "Longueur minimale 12 (14 pour les comptes à privilèges) dans la stratégie de mot de passe du domaine, ou des stratégies affinées (PSO).",
			Eval:        func(d Data) (Status, string) { return numAtLeast(d, "password_policy.min_length", 12) }},
		Check{ID: "AD-LOCKOUT", Platform: ad, Domain: "identity", Level: Medium,
			Title: "Account lockout configured", TitleFR: "Verrouillage des comptes après des échecs répétés",
			Refs:        []string{refCISWin + " — Account Lockout Policy"},
			Risk:        "Sans verrouillage, un attaquant peut essayer des mots de passe sans limite.",
			Remediation: "Seuil de verrouillage entre 5 et 10 échecs, avec une durée d'au moins 15 minutes.",
			Eval: func(d Data) (Status, string) {
				v, ok := d.Num("password_policy.lockout_threshold")
				if !ok {
					return Unknown, "password_policy.lockout_threshold not collected"
				}
				if v >= 1 && v <= 10 {
					return Pass, fmt.Sprintf("lockout after %g failures", v)
				}
				return Fail, fmt.Sprintf("seuil de verrouillage %g (0 = jamais)", v)
			}},
		Check{ID: "AD-KRBTGT-AGE", Platform: ad, Domain: "identity", Level: High,
			Title: "krbtgt password changed within 180 days", TitleFR: "Clé maîtresse Kerberos (krbtgt) renouvelée depuis moins de 6 mois",
			Refs:        []string{refADSec, refADHyg},
			Risk:        "Une clé krbtgt ancienne, si elle a été volée un jour, permet de forger des accès à tout le domaine (« golden ticket »).",
			Remediation: "Renouveler le mot de passe de krbtgt deux fois (à 10 heures d'intervalle au moins), puis tous les 6 mois.",
			Eval:        func(d Data) (Status, string) { return numAtMost(d, "krbtgt.password_age_days", 180) }},
		Check{ID: "AD-DOMAIN-ADMINS", Platform: ad, Domain: "identity", Level: High,
			Title: "Few members in the privileged groups (at most 5)", TitleFR: "Peu de membres dans les groupes d'administration du domaine",
			Refs:        []string{refADSec, refMSTier},
			Risk:        "Chaque compte administrateur du domaine en plus est une porte de plus vers la prise de contrôle totale.",
			Remediation: "Réduire Admins du domaine, Administrateurs de l'entreprise et Administrateurs du schéma aux seuls comptes nécessaires, dédiés à l'administration.",
			Eval: func(d Data) (Status, string) {
				l, ok := d.List("privileged.domain_admins")
				if !ok {
					return Unknown, "privileged.domain_admins not collected"
				}
				if len(l) <= 5 {
					return Pass, fmt.Sprintf("%d member(s): %s", len(l), strings.Join(Names(l, 10), ", "))
				}
				return Fail, fmt.Sprintf("%d membres : %s", len(l), strings.Join(Names(l, 10), ", "))
			}},
		Check{ID: "AD-PRIV-NEVER-EXPIRES", Platform: ad, Domain: "identity", Level: Medium,
			Title: "No privileged account with a password that never expires", TitleFR: "Aucun compte à privilèges avec un mot de passe qui n'expire jamais",
			Refs:        []string{refADSec},
			Risk:        "Le mot de passe d'un compte puissant peut avoir fuité il y a des années et rester valable.",
			Remediation: "Retirer « le mot de passe n'expire jamais » des comptes à privilèges ; pour les comptes de service, utiliser des gMSA.",
			Eval:        func(d Data) (Status, string) { return listEmpty(d, "privileged.password_never_expires") }},
		Check{ID: "AD-KERBEROASTABLE", Platform: ad, Domain: "identity", Level: High,
			Title: "No privileged user account with an SPN (Kerberoasting)", TitleFR: "Aucun compte à privilèges exposé au « Kerberoasting »",
			Refs:        []string{refADSec, "MITRE ATT&CK T1558.003"},
			Risk:        "N'importe quel utilisateur du domaine peut récupérer de quoi casser hors ligne le mot de passe de ces comptes.",
			Remediation: "Retirer les SPN inutiles, passer les comptes de service en gMSA, ou leur donner des mots de passe aléatoires de plus de 25 caractères et AES seulement.",
			Eval:        func(d Data) (Status, string) { return listEmpty(d, "kerberos.privileged_with_spn") }},
		Check{ID: "AD-ASREP", Platform: ad, Domain: "identity", Level: High,
			Title: "No account without Kerberos pre-authentication", TitleFR: "Aucun compte sans pré-authentification Kerberos (« AS-REP roasting »)",
			Refs:        []string{refADSec, "MITRE ATT&CK T1558.004"},
			Risk:        "Un attaquant sans compte peut obtenir de quoi casser le mot de passe de ces comptes.",
			Remediation: "Réactiver la pré-authentification Kerberos (décocher « ne pas exiger la pré-authentification »).",
			Eval:        func(d Data) (Status, string) { return listEmpty(d, "kerberos.no_preauth") }},
		Check{ID: "AD-UNCONSTRAINED-DELEGATION", Platform: ad, Domain: "identity", Level: Critical,
			Title: "No unconstrained delegation outside domain controllers", TitleFR: "Aucune délégation Kerberos non contrainte hors contrôleurs de domaine",
			Refs:        []string{refADSec, "MITRE ATT&CK T1558"},
			Risk:        "Prendre la main sur l'une de ces machines permet d'usurper les administrateurs qui s'y connectent, jusqu'au contrôle du domaine.",
			Remediation: "Remplacer par une délégation contrainte (ou basée sur les ressources) et marquer les comptes sensibles « ne peut pas être délégué ».",
			Eval:        func(d Data) (Status, string) { return listEmpty(d, "kerberos.unconstrained_delegation") }},
		Check{ID: "AD-LAPS", Platform: ad, Domain: "identity", Level: High,
			Title: "Local administrator passwords managed by LAPS", TitleFR: "Mots de passe des administrateurs locaux tous différents (LAPS)",
			Refs:        []string{refADHyg, refHygiene},
			Risk:        "Le même mot de passe administrateur local partout permet de passer d'un poste à tous les autres.",
			Remediation: "Déployer Windows LAPS sur tous les postes et serveurs membres.",
			Eval:        func(d Data) (Status, string) { return numAtLeast(d, "laps.coverage_percent", 95) }},
		Check{ID: "AD-STALE-ACCOUNTS", Platform: ad, Domain: "identity", Level: Medium,
			Title: "No enabled account unused for 180 days", TitleFR: "Aucun compte actif inutilisé depuis plus de 6 mois",
			Refs:        []string{refADHyg, refHygiene},
			Risk:        "Les comptes oubliés (anciens salariés, prestataires) sont des accès que personne ne surveille.",
			Remediation: "Désactiver puis supprimer les comptes inactifs après vérification avec les responsables.",
			Eval:        func(d Data) (Status, string) { return numAtMost(d, "accounts.stale_enabled_count", 0) }},
		Check{ID: "AD-PROTECTED-USERS", Platform: ad, Domain: "identity", Level: Medium,
			Title: "Privileged accounts in Protected Users", TitleFR: "Comptes d'administration dans le groupe « Protected Users »",
			Refs:        []string{refADSec},
			Risk:        "Les identifiants des administrateurs restent plus faciles à voler en mémoire.",
			Remediation: "Ajouter les comptes d'administration du domaine au groupe Protected Users (après tests).",
			Eval:        func(d Data) (Status, string) { return listEmpty(d, "privileged.not_in_protected_users") }},
		Check{ID: "AD-LDAP-SIGNING", Platform: ad, Domain: "network", Level: High,
			Title: "LDAP signing required on domain controllers", TitleFR: "Signature LDAP exigée par les contrôleurs de domaine",
			Refs:        []string{refADSec, refCISWin},
			Risk:        "Sans signature, un attaquant du réseau peut relayer des authentifications vers l'annuaire.",
			Remediation: "Stratégie « Contrôleur de domaine : conditions requises pour la signature de serveur LDAP » = Exiger la signature, plus la liaison de canal LDAPS.",
			Eval:        func(d Data) (Status, string) { return boolIs(d, "dc.ldap_signing_required", true) }},
		Check{ID: "AD-NTLMV1", Platform: ad, Domain: "network", Level: High,
			Title: "LM and NTLMv1 refused", TitleFR: "Anciens protocoles d'authentification LM et NTLMv1 refusés",
			Refs:        []string{refADSec, refCISWin + " — LAN Manager authentication level"},
			Risk:        "Ces protocoles se cassent en quelques minutes et permettent de voler des identifiants.",
			Remediation: "Niveau d'authentification LAN Manager = 5 (« Envoyer uniquement NTLMv2, refuser LM et NTLM »).",
			Eval:        func(d Data) (Status, string) { return numAtLeast(d, "dc.lm_compatibility_level", 5) }},
		Check{ID: "AD-SMB1", Platform: ad, Domain: "network", Level: High,
			Title: "SMBv1 disabled on domain controllers", TitleFR: "Ancien protocole de partage SMBv1 désactivé",
			Refs:        []string{refCISWin, refHygiene},
			Risk:        "SMBv1 a servi aux attaques massives (WannaCry, NotPetya).",
			Remediation: "Désinstaller la fonctionnalité SMB 1.0/CIFS.",
			Eval:        func(d Data) (Status, string) { return boolIs(d, "dc.smb1_enabled", false) }},
		Check{ID: "AD-FUNCTIONAL-LEVEL", Platform: ad, Domain: "hardening", Level: Medium,
			Title: "Domain functional level at least Windows Server 2016", TitleFR: "Niveau fonctionnel du domaine récent (2016 ou plus)",
			Refs:        []string{refADSec},
			Risk:        "Un niveau ancien empêche d'activer les protections récentes (Protected Users complet, Kerberos durci).",
			Remediation: "Remplacer les contrôleurs de domaine anciens puis relever le niveau fonctionnel.",
			Eval:        func(d Data) (Status, string) { return numAtLeast(d, "domain.functional_level", 7) }},
		Check{ID: "AD-ADMINSDHOLDER-ORPHANS", Platform: ad, Domain: "identity", Level: Low,
			Title: "No orphan adminCount accounts", TitleFR: "Pas d'anciens administrateurs gardant des protections spéciales (adminCount)",
			Refs:        []string{refADSec},
			Risk:        "Ces comptes échappent aux délégations normales et signalent souvent d'anciens droits oubliés.",
			Remediation: "Vérifier ces comptes, remettre adminCount à 0 et réactiver l'héritage des autorisations.",
			Eval:        func(d Data) (Status, string) { return listEmpty(d, "privileged.orphan_admincount") }},
		Check{ID: "AD-AUDIT-POLICY", Platform: ad, Domain: "logging", Level: Medium,
			Title: "Advanced audit policy on domain controllers", TitleFR: "Journalisation avancée des contrôleurs de domaine",
			Refs:        []string{refCISWin + " — Advanced Audit Policy Configuration", refHygiene},
			Risk:        "Sans ces journaux, une prise de contrôle du domaine passe inaperçue.",
			Remediation: "Auditer au minimum : ouverture de session, gestion des comptes, modifications des groupes, accès au service d'annuaire, Kerberos.",
			Eval:        func(d Data) (Status, string) { return listEmpty(d, "dc.audit_missing_categories") }},
	)

	const w = "windows"
	register(
		Check{ID: "WIN-OS-SUPPORTED", Platform: w, Domain: "patching", Level: Critical,
			Title: "Windows version still receives security updates", TitleFR: "Version de Windows encore maintenue par Microsoft",
			Refs:        []string{"Microsoft — politique de cycle de vie (Lifecycle)", refCISWin},
			Risk:        "Une version hors support ne reçoit plus aucun correctif : chaque nouvelle faille reste ouverte pour toujours.",
			Remediation: "Migrer vers une version maintenue, ou souscrire aux mises à jour de sécurité étendues (ESU) le temps de la migration et isoler la machine.",
			Eval:        osSupported},
		Check{ID: "WIN-UPDATES", Platform: w, Domain: "patching", Level: High,
			Title: "Last update installed within 35 days", TitleFR: "Mises à jour Windows installées depuis moins de 35 jours",
			Refs:        []string{refCISWin, refHygiene},
			Risk:        "Des faiblesses corrigées chaque mois par Microsoft restent exploitables.",
			Remediation: "Appliquer les mises à jour mensuelles (WSUS, Intune ou Windows Update for Business).",
			Eval:        func(d Data) (Status, string) { return numAtMost(d, "updates.days_since_last", 35) }},
		Check{ID: "WIN-FIREWALL", Platform: w, Domain: "network", Level: Medium,
			Title: "Windows firewall on for every profile", TitleFR: "Pare-feu Windows actif sur tous les profils",
			Refs:        []string{refCISWin + " — Windows Defender Firewall"},
			Risk:        "Les services de la machine sont joignables sans filtrage.",
			Remediation: "Activer le pare-feu pour les profils domaine, privé et public.",
			Eval:        func(d Data) (Status, string) { return listEmpty(d, "firewall.disabled_profiles") }},
		Check{ID: "WIN-DEFENDER", Platform: w, Domain: "hardening", Level: High,
			Title: "Antivirus real-time protection on", TitleFR: "Protection antivirus en temps réel active",
			Refs:        []string{refCISWin + " — Microsoft Defender Antivirus"},
			Risk:        "Un logiciel malveillant connu peut s'exécuter sans être arrêté.",
			Remediation: "Activer la protection en temps réel de Defender ou de l'antivirus en place.",
			Eval:        func(d Data) (Status, string) { return boolIs(d, "defender.realtime", true) }},
		Check{ID: "WIN-BITLOCKER", Platform: w, Domain: "data", Level: Medium,
			Title: "System drive encrypted", TitleFR: "Disque système chiffré (BitLocker)",
			Refs:        []string{refCISWin + " — BitLocker", refHygiene},
			Risk:        "Un ordinateur volé livre toutes ses données.",
			Remediation: "Activer BitLocker avec TPM sur le disque système et sauvegarder la clé de récupération dans l'annuaire.",
			Eval:        func(d Data) (Status, string) { return boolIs(d, "bitlocker.system_drive_protected", true) }},
		Check{ID: "WIN-SMB1", Platform: w, Domain: "network", Level: High,
			Title: "SMBv1 disabled", TitleFR: "Ancien protocole SMBv1 désactivé",
			Refs:        []string{refCISWin},
			Risk:        "SMBv1 a servi aux attaques massives (WannaCry, NotPetya).",
			Remediation: "Désinstaller la fonctionnalité SMB 1.0/CIFS.",
			Eval:        func(d Data) (Status, string) { return boolIs(d, "smb.smb1_enabled", false) }},
		Check{ID: "WIN-SMB-SIGNING", Platform: w, Domain: "network", Level: Medium,
			Title: "SMB signing required", TitleFR: "Signature des échanges SMB exigée",
			Refs:        []string{refCISWin},
			Risk:        "Un attaquant du réseau peut relayer les authentifications vers cette machine.",
			Remediation: "Stratégie « Serveur réseau Microsoft : communications signées numériquement (toujours) » = Activé.",
			Eval:        func(d Data) (Status, string) { return boolIs(d, "smb.signing_required", true) }},
		Check{ID: "WIN-RDP-NLA", Platform: w, Domain: "network", Level: Medium,
			Title: "Remote Desktop requires Network Level Authentication", TitleFR: "Bureau à distance avec authentification préalable (NLA)",
			Refs:        []string{refCISWin + " — Remote Desktop Services"},
			Risk:        "Sans NLA, le service est exposé à des attaques avant toute authentification.",
			Remediation: "Exiger l'authentification au niveau du réseau ; restreindre RDP aux postes d'administration.",
			Eval: func(d Data) (Status, string) {
				on, ok := d.Bool("rdp.enabled")
				if !ok {
					return Unknown, "rdp.enabled not collected"
				}
				if !on {
					return NotApplicable, "Remote Desktop disabled"
				}
				return boolIs(d, "rdp.nla", true)
			}},
		Check{ID: "WIN-LOCAL-ADMINS", Platform: w, Domain: "identity", Level: Medium,
			Title: "Few local administrators (at most 3)", TitleFR: "Peu d'administrateurs locaux sur la machine",
			Refs:        []string{refMSTier, refHygiene},
			Risk:        "Chaque administrateur local en plus peut prendre le contrôle de la machine et voler les identifiants qui s'y trouvent.",
			Remediation: "Retirer les utilisateurs des administrateurs locaux ; passer par un groupe d'administration dédié.",
			Eval: func(d Data) (Status, string) {
				l, ok := d.List("accounts.local_admins")
				if !ok {
					return Unknown, "accounts.local_admins not collected"
				}
				if len(l) <= 3 {
					return Pass, strings.Join(Names(l, 10), ", ")
				}
				return Fail, fmt.Sprintf("%d: %s", len(l), strings.Join(Names(l, 10), ", "))
			}},
		Check{ID: "WIN-LSA-PROTECTION", Platform: w, Domain: "hardening", Level: Medium,
			Title: "LSA protection enabled", TitleFR: "Protection de la mémoire des identifiants (LSA) activée",
			Refs:        []string{refCISWin, "MITRE ATT&CK T1003.001"},
			Risk:        "Les identifiants en mémoire peuvent être volés par un attaquant administrateur (outils de type mimikatz).",
			Remediation: "RunAsPPL = 1 (et Credential Guard sur les postes compatibles).",
			Eval:        func(d Data) (Status, string) { return boolIs(d, "lsa.run_as_ppl", true) }},
		Check{ID: "WIN-POWERSHELL-LOGGING", Platform: w, Domain: "logging", Level: Low,
			Title: "PowerShell script block logging", TitleFR: "Journalisation des scripts PowerShell",
			Refs:        []string{refCISWin + " — Windows PowerShell"},
			Risk:        "Les attaquants utilisent beaucoup PowerShell : sans journal, leurs actions ne se voient pas.",
			Remediation: "Activer « Turn on PowerShell Script Block Logging ».",
			Eval:        func(d Data) (Status, string) { return boolIs(d, "logging.ps_script_block", true) }},
		Check{ID: "WIN-AUTORUN", Platform: w, Domain: "hardening", Level: Low,
			Title: "AutoRun disabled for every drive", TitleFR: "Exécution automatique des clés USB désactivée",
			Refs:        []string{refCISWin + " — AutoPlay Policies", refHygiene},
			Risk:        "Une clé USB piégée peut lancer un programme à son insertion.",
			Remediation: "Désactiver l'exécution automatique pour tous les lecteurs.",
			Eval:        func(d Data) (Status, string) { return boolIs(d, "autorun.disabled_all", true) }},
	)
}
