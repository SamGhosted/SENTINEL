// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package confaudit

import (
	"fmt"
	"strings"
)

// Helpers shared by the platform checks.

func strIs(d Data, path string, ok func(string) bool, want string) (Status, string) {
	v, present := d.Str(path)
	if !present {
		return Unknown, path + " not collected"
	}
	if ok(strings.ToLower(v)) {
		return Pass, path + " = " + v
	}
	return Fail, fmt.Sprintf("%s = %s (attendu : %s)", path, v, want)
}

func numAtMost(d Data, path string, max float64) (Status, string) {
	v, ok := d.Num(path)
	if !ok {
		return Unknown, path + " not collected"
	}
	if v <= max {
		return Pass, fmt.Sprintf("%s = %g", path, v)
	}
	return Fail, fmt.Sprintf("%s = %g (attendu : au plus %g)", path, v, max)
}

func numAtLeast(d Data, path string, min float64) (Status, string) {
	v, ok := d.Num(path)
	if !ok {
		return Unknown, path + " not collected"
	}
	if v >= min {
		return Pass, fmt.Sprintf("%s = %g", path, v)
	}
	return Fail, fmt.Sprintf("%s = %g (attendu : au moins %g)", path, v, min)
}

func boolIs(d Data, path string, want bool) (Status, string) {
	v, ok := d.Bool(path)
	if !ok {
		return Unknown, path + " not collected"
	}
	if v == want {
		return Pass, fmt.Sprintf("%s = %t", path, v)
	}
	return Fail, fmt.Sprintf("%s = %t (attendu : %t)", path, v, want)
}

// listEmpty passes when the list is present and empty; it shows the
// offending entries otherwise.
func listEmpty(d Data, path string) (Status, string) {
	l, ok := d.List(path)
	if !ok {
		return Unknown, path + " not collected"
	}
	if len(l) == 0 {
		return Pass, path + ": none"
	}
	return Fail, fmt.Sprintf("%s: %d — %s", path, len(l), strings.Join(Names(l, 10), ", "))
}

func eq(want ...string) func(string) bool {
	return func(v string) bool {
		for _, w := range want {
			if v == w {
				return true
			}
		}
		return false
	}
}

func init() {
	const p = "linux"
	register(
		Check{ID: "LNX-SSH-ROOT", Platform: p, Domain: "identity", Level: High,
			Title: "SSH root login disabled", TitleFR: "Connexion SSH directe de root interdite",
			Refs:        []string{"CIS Linux Benchmark — SSH Server", "ANSSI — Usage sécurisé d'(Open)SSH"},
			Risk:        "Un attaquant peut tenter de deviner directement le mot de passe du compte le plus puissant.",
			Remediation: "Dans /etc/ssh/sshd_config : PermitRootLogin no, puis redémarrer sshd ; utiliser un compte nominatif et sudo.",
			Eval:        func(d Data) (Status, string) { return strIs(d, "sshd.permitrootlogin", eq("no"), "no") }},
		Check{ID: "LNX-SSH-PASSWORD", Platform: p, Domain: "identity", Level: Medium,
			Title: "SSH password authentication disabled", TitleFR: "Connexion SSH par mot de passe désactivée (clés uniquement)",
			Refs:        []string{"CIS Linux Benchmark — SSH Server", "ANSSI — Usage sécurisé d'(Open)SSH"},
			Risk:        "Les mots de passe peuvent être devinés ou volés ; les clés résistent bien mieux.",
			Remediation: "PasswordAuthentication no et KbdInteractiveAuthentication no, après avoir déployé les clés des administrateurs.",
			Eval:        func(d Data) (Status, string) { return strIs(d, "sshd.passwordauthentication", eq("no"), "no") }},
		Check{ID: "LNX-SSH-EMPTY", Platform: p, Domain: "identity", Level: Critical,
			Title: "SSH empty passwords refused", TitleFR: "Mots de passe vides refusés en SSH",
			Refs:        []string{"CIS Linux Benchmark — SSH Server"},
			Risk:        "Un compte sans mot de passe serait ouvert à tous.",
			Remediation: "PermitEmptyPasswords no.",
			Eval:        func(d Data) (Status, string) { return strIs(d, "sshd.permitemptypasswords", eq("no"), "no") }},
		Check{ID: "LNX-SSH-TRIES", Platform: p, Domain: "identity", Level: Low,
			Title: "SSH MaxAuthTries at most 4", TitleFR: "Nombre d'essais SSH limité (4 au plus)",
			Refs:        []string{"CIS Linux Benchmark — SSH Server"},
			Risk:        "Plus d'essais par connexion facilitent la recherche de mot de passe.",
			Remediation: "MaxAuthTries 4.",
			Eval:        func(d Data) (Status, string) { return numAtMost(d, "sshd.maxauthtries", 4) }},
		Check{ID: "LNX-SSH-CIPHERS", Platform: p, Domain: "network", Level: Medium,
			Title: "SSH weak ciphers and MACs disabled", TitleFR: "Chiffrements SSH faibles désactivés",
			Refs:        []string{"CIS Linux Benchmark — SSH Server", "ANSSI — Usage sécurisé d'(Open)SSH"},
			Risk:        "Des algorithmes anciens (CBC, 3DES, SHA-1) affaiblissent la protection des échanges.",
			Remediation: "Ne garder que des chiffrements AEAD (chacha20-poly1305, aes-gcm, aes-ctr) et des MAC SHA-2 (-etm).",
			Eval: func(d Data) (Status, string) {
				c, ok1 := d.Str("sshd.ciphers")
				m, ok2 := d.Str("sshd.macs")
				if !ok1 || !ok2 {
					return Unknown, "sshd.ciphers / sshd.macs not collected"
				}
				var weak []string
				for _, a := range strings.Split(strings.ToLower(c+","+m), ",") {
					if strings.Contains(a, "cbc") || strings.Contains(a, "3des") || strings.Contains(a, "arcfour") ||
						strings.HasPrefix(a, "hmac-sha1") || strings.HasPrefix(a, "hmac-md5") || strings.Contains(a, "umac-64") {
						weak = append(weak, a)
					}
				}
				if len(weak) == 0 {
					return Pass, "no weak cipher or MAC offered"
				}
				return Fail, "faibles : " + strings.Join(weak, ", ")
			}},
		Check{ID: "LNX-UID0", Platform: p, Domain: "identity", Level: Critical,
			Title: "Only root has UID 0", TitleFR: "Seul root a les pleins pouvoirs (UID 0)",
			Refs:        []string{"CIS Linux Benchmark — User and Group Settings"},
			Risk:        "Un second compte UID 0 est souvent une porte dérobée.",
			Remediation: "Supprimer ou renuméroter tout compte UID 0 autre que root, après enquête.",
			Eval: func(d Data) (Status, string) {
				l, ok := d.List("accounts.uid0")
				if !ok {
					return Unknown, "accounts.uid0 not collected"
				}
				n := Names(l, 10)
				if len(n) == 1 && n[0] == "root" {
					return Pass, "uid 0: root"
				}
				return Fail, "uid 0 : " + strings.Join(n, ", ")
			}},
		Check{ID: "LNX-EMPTY-PASSWORD", Platform: p, Domain: "identity", Level: Critical,
			Title: "No account with an empty password", TitleFR: "Aucun compte sans mot de passe",
			Refs:        []string{"CIS Linux Benchmark — User and Group Settings"},
			Risk:        "N'importe qui peut ouvrir une session avec ces comptes.",
			Remediation: "Verrouiller ces comptes (passwd -l) ou leur donner un mot de passe.",
			Eval:        func(d Data) (Status, string) { return listEmpty(d, "accounts.empty_password") }},
		Check{ID: "LNX-PASS-MAXDAYS", Platform: p, Domain: "identity", Level: Low,
			Title: "Password maximum age at most 365 days", TitleFR: "Mots de passe renouvelés au moins une fois par an",
			Refs:        []string{"CIS Linux Benchmark — User Accounts and Environment"},
			Risk:        "Un mot de passe volé reste utilisable indéfiniment.",
			Remediation: "PASS_MAX_DAYS 365 dans /etc/login.defs (et chage pour les comptes existants).",
			Eval:        func(d Data) (Status, string) { return numAtMost(d, "login_defs.pass_max_days", 365) }},
		Check{ID: "LNX-SUDO-NOPASSWD", Platform: p, Domain: "identity", Level: Medium,
			Title: "No sudo rule without password", TitleFR: "Aucune élévation de droits sans mot de passe (sudo NOPASSWD)",
			Refs:        []string{"CIS Linux Benchmark — Configure privilege escalation", "ANSSI BP-028 — Recommandations de configuration d'un système GNU/Linux"},
			Risk:        "Un compte compromis devient administrateur sans aucune barrière.",
			Remediation: "Retirer NOPASSWD des règles sudo, sauf commande précise et justifiée.",
			Eval:        func(d Data) (Status, string) { return listEmpty(d, "sudo.nopasswd") }},
		Check{ID: "LNX-UPDATES", Platform: p, Domain: "patching", Level: High,
			Title: "No pending security update", TitleFR: "Aucune mise à jour de sécurité en attente",
			Refs:        []string{"CIS Linux Benchmark — Software updates", "ANSSI — Guide d'hygiène informatique"},
			Risk:        "Des faiblesses connues et corrigées par l'éditeur restent exploitables sur ce serveur.",
			Remediation: "Appliquer les mises à jour de sécurité (apt upgrade / dnf update --security) et planifier leur application régulière.",
			Eval:        func(d Data) (Status, string) { return numAtMost(d, "updates.security_pending", 0) }},
		Check{ID: "LNX-FIREWALL", Platform: p, Domain: "network", Level: Medium,
			Title: "Host firewall active", TitleFR: "Pare-feu local actif",
			Refs:        []string{"CIS Linux Benchmark — Host Based Firewall"},
			Risk:        "Tout service lancé par erreur est aussitôt joignable du réseau.",
			Remediation: "Activer nftables, ufw ou firewalld avec une politique « tout refuser sauf ».",
			Eval:        func(d Data) (Status, string) { return boolIs(d, "firewall.active", true) }},
		Check{ID: "LNX-AUDITD", Platform: p, Domain: "logging", Level: Medium,
			Title: "Audit daemon running", TitleFR: "Journal d'audit du système actif (auditd)",
			Refs:        []string{"CIS Linux Benchmark — Configure System Accounting (auditd)", "ANSSI BP-028 — Recommandations de configuration d'un système GNU/Linux"},
			Risk:        "Sans journal d'audit, une intrusion ne laisse pas de trace exploitable pour l'enquête.",
			Remediation: "Installer et activer auditd avec des règles sur les comptes, sudo et les fichiers sensibles.",
			Eval:        func(d Data) (Status, string) { return boolIs(d, "logging.auditd_active", true) }},
		Check{ID: "LNX-REMOTE-LOG", Platform: p, Domain: "logging", Level: Low,
			Title: "Logs forwarded off the host", TitleFR: "Journaux envoyés hors du serveur",
			Refs:        []string{"CIS Linux Benchmark — Configure Logging", "ANSSI — Guide d'hygiène informatique"},
			Risk:        "Un attaquant qui prend la machine peut effacer ses traces locales.",
			Remediation: "Envoyer les journaux vers un collecteur (rsyslog/journald vers GHOST Blue ou un SIEM).",
			Eval:        func(d Data) (Status, string) { return boolIs(d, "logging.remote", true) }},
		Check{ID: "LNX-TIME", Platform: p, Domain: "logging", Level: Low,
			Title: "Time synchronised", TitleFR: "Horloge synchronisée",
			Refs:        []string{"CIS Linux Benchmark — Time Synchronization"},
			Risk:        "Des horloges fausses rendent les journaux inutilisables pour reconstituer une attaque.",
			Remediation: "Activer chrony ou systemd-timesyncd.",
			Eval:        func(d Data) (Status, string) { return boolIs(d, "time.synchronized", true) }},
		Check{ID: "LNX-ASLR", Platform: p, Domain: "hardening", Level: Medium,
			Title: "Full address space randomisation", TitleFR: "Protection mémoire ASLR complète",
			Refs:        []string{"CIS Linux Benchmark — Additional Process Hardening", "ANSSI BP-028 — Recommandations de configuration d'un système GNU/Linux"},
			Risk:        "L'exploitation de faiblesses mémoire est plus facile.",
			Remediation: "kernel.randomize_va_space = 2.",
			Eval:        func(d Data) (Status, string) { return numAtLeast(d, "sysctl.kernel.randomize_va_space", 2) }},
		Check{ID: "LNX-IP-FORWARD", Platform: p, Domain: "network", Level: Low,
			Title: "IP forwarding disabled (not a router)", TitleFR: "Le serveur ne route pas le trafic des autres",
			Refs:        []string{"CIS Linux Benchmark — Network Parameters"},
			Risk:        "Un serveur qui route peut servir de pont entre réseaux séparés.",
			Remediation: "net.ipv4.ip_forward = 0 sauf rôle de routeur documenté.",
			Eval:        func(d Data) (Status, string) { return numAtMost(d, "sysctl.net.ipv4.ip_forward", 0) }},
		Check{ID: "LNX-REDIRECTS", Platform: p, Domain: "network", Level: Low,
			Title: "ICMP redirects refused", TitleFR: "Redirections réseau (ICMP) refusées",
			Refs:        []string{"CIS Linux Benchmark — Network Parameters"},
			Risk:        "Un attaquant du réseau local peut détourner le trafic.",
			Remediation: "net.ipv4.conf.all.accept_redirects = 0.",
			Eval:        func(d Data) (Status, string) { return numAtMost(d, "sysctl.net.ipv4.conf.all.accept_redirects", 0) }},
		Check{ID: "LNX-WORLD-WRITABLE", Platform: p, Domain: "hardening", Level: Medium,
			Title: "No world-writable system file", TitleFR: "Aucun fichier système modifiable par tous",
			Refs:        []string{"CIS Linux Benchmark — System File Permissions"},
			Risk:        "N'importe quel utilisateur peut modifier ces fichiers et piéger le système.",
			Remediation: "Retirer le droit d'écriture pour tous (chmod o-w) après vérification.",
			Eval:        func(d Data) (Status, string) { return listEmpty(d, "files.world_writable") }},
		Check{ID: "LNX-INSECURE-SERVICES", Platform: p, Domain: "network", Level: High,
			Title: "No clear-text remote service listening", TitleFR: "Aucun service d'accès à distance non chiffré (telnet, rsh, ftp)",
			Refs:        []string{"CIS Linux Benchmark — Special Purpose Services / Service Clients", "ANSSI — Guide d'hygiène informatique"},
			Risk:        "Les mots de passe circulent en clair sur le réseau.",
			Remediation: "Désinstaller telnetd, rsh, ftp en clair ; utiliser SSH et SFTP.",
			Eval: func(d Data) (Status, string) {
				l, ok := d.List("network.listening")
				if !ok {
					return Unknown, "network.listening not collected"
				}
				var bad []string
				for _, x := range l {
					m, _ := x.(map[string]any)
					port, _ := m["port"].(float64)
					if port == 23 || port == 21 || port == 512 || port == 513 || port == 514 || port == 69 {
						bad = append(bad, fmt.Sprintf("%v:%g (%v)", m["address"], port, m["process"]))
					}
				}
				if len(bad) == 0 {
					return Pass, fmt.Sprintf("%d listening socket(s), none in clear text", len(l))
				}
				return Fail, strings.Join(bad, ", ")
			}},
		Check{ID: "LNX-TMP-NOEXEC", Platform: p, Domain: "hardening", Level: Low,
			Title: "Temporary directory /tmp mounted noexec", TitleFR: "Le répertoire temporaire n'exécute pas de programme",
			Refs:        []string{"CIS Linux Benchmark — Filesystem Configuration"},
			Risk:        "Un attaquant dépose souvent ses outils dans /tmp pour les lancer.",
			Remediation: "Monter /tmp avec nodev,nosuid,noexec.",
			Eval: func(d Data) (Status, string) {
				v, ok := d.Str("mounts.tmp_options")
				if !ok {
					return Unknown, "mounts.tmp_options not collected"
				}
				if strings.Contains(v, "noexec") {
					return Pass, "/tmp: " + v
				}
				return Fail, "/tmp: " + v
			}},
	)
}
