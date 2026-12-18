// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package main

import (
	"fmt"
	"github.com/SamGhosted/SENTINEL/ghost/internal/netmap"
	"net"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/finding"
)

// assessSummary renders a plain-language (French) summary of an assessment:
// the devices found and, separately, the points worth looking at first. It is
// deliberately jargon-free so a non-specialist can read it; the full detail
// stays in the written report.
func assessSummary(res assessResult, operator string, now time.Time, reportPath string) string {
	var b strings.Builder
	w := func(f string, a ...any) { fmt.Fprintf(&b, f, a...) }

	w("GHOST — bilan de ton réseau\n")
	w("Réseau(x) analysé(s) : %s\n", assessJoinPrefixes(res.Ranges))
	w("Analyse autorisée par %s le %s — lecture seule, uniquement dans ton périmètre.\n\n",
		oneLineFR(operator), now.Format("2006-01-02 15:04 UTC"))

	// Devices.
	w("APPAREILS TROUVÉS : %d\n", len(res.Devices))
	if len(res.Devices) == 0 {
		w("  Aucun appareil n'a répondu sur les ports vérifiés. C'est normal sur un\n")
		w("  réseau NAT isolé (par ex. une VM en mode NAT) : passe la VM en « accès par\n")
		w("  pont » pour voir ton vrai réseau, ou vérifie que des équipements sont allumés.\n")
	}
	for _, d := range res.Devices {
		w("  • %s — %s\n", d.Address, frDeviceType(d.Type))
		if len(d.Services) > 0 {
			parts := make([]string, 0, len(d.Services))
			for _, s := range d.Services {
				parts = append(parts, fmt.Sprintf("%d (%s)", s.Port, frService(s.Service, s.Port)))
			}
			w("      ports ouverts : %s\n", strings.Join(parts, ", "))
		}
	}
	w("\n")

	// Priorities: everything that is not a plain inventory observation.
	var prio []finding.Finding
	for _, f := range res.Findings {
		if f.Severity != finding.Info {
			prio = append(prio, f)
		}
	}
	sort.SliceStable(prio, func(i, j int) bool { return sevRankFR(prio[i].Severity) < sevRankFR(prio[j].Severity) })

	w("À REGARDER EN PRIORITÉ : %d\n", len(prio))
	if len(prio) == 0 {
		w("  Aucun problème trouvé sur les points vérifiés ci-dessous. Cela ne veut pas\n")
		w("  dire que le réseau est sûr : seuls ces points ont été regardés.\n")
	}
	for _, f := range prio {
		w("  • [%s] %s — %s\n", frSeverity(f.Severity), f.Target, frExplain(f))
	}
	w("\n")

	// What was and was not looked at: never let "nothing found" read as "safe".
	w("CE QUI A ÉTÉ VÉRIFIÉ :\n")
	w("  • appareils qui répondent et services ouverts sur les ports %s\n", assessPortList(res.Ports))
	w("  • services sensibles exposés (accès à distance, partage de fichiers, bases de données)\n")
	w("  • sites web sans chiffrement (HTTP), logiciels qui annoncent leur version,\n")
	w("    certificats expirés ou proches de l'expiration, versions TLS dépassées\n")
	if res.CVEChecked {
		w("  • versions comparées à la base de vulnérabilités connues (OSV)\n")
	}
	w("CE QUI N'A PAS ÉTÉ VÉRIFIÉ :\n")
	w("  • les autres ports, les appareils éteints ou qui ne répondent pas\n")
	if !res.CVEChecked {
		w("  • les vulnérabilités connues des versions trouvées : aucune base chargée\n")
		w("    (Assistant › « Interroger OSV pour des paquets », puis relancer l'évaluation)\n")
	}
	w("  • le contenu des sites web (en-têtes de sécurité, fichiers exposés comme /.git,\n")
	w("    pages d'administration) : il demande une évaluation sous mandat signé\n")
	w("    (Évaluer › contrôles web de niveau 3, voir le guide utilisateur)\n")
	if eps := assessTLSEndpoints(res.Devices); len(eps) > 0 {
		w("  • les anciennes versions TLS et les suites faibles encore acceptées : à vérifier avec\n")
		w("    Résultats › Certificats › Analyser, avec : %s\n", strings.Join(eps, ", "))
	}
	w("  • les mots de passe, les comptes, les mises à jour des postes\n\n")

	// Notes.
	if res.Partial {
		w("Note : certains sous-réseaux n'ont pas pu être balayés (voir les messages ci-dessus) ; le bilan est partiel.\n")
	}
	w("Détail de chaque constat (gravité, preuve, remédiation) : Résultats › Constats.\n")
	_ = reportPath
	w("\nRappel : un « type » d'appareil et une version sont des hypothèses (ce que le service annonce), pas une certitude.\n")
	return b.String()
}

// frDeviceType names a netmap device type in plain French.
func frDeviceType(t string) string {
	switch t {
	case "web-server":
		return "Serveur web (site ou interface web)"
	case "mail-server":
		return "Serveur de messagerie"
	case "file-transfer-server":
		return "Serveur de fichiers (FTP)"
	case "database-server":
		return "Base de données"
	case "printer":
		return "Imprimante"
	case "network-equipment":
		return "Équipement réseau (box, routeur, switch)"
	case "windows-host":
		return "Machine Windows"
	case "remote-access-host":
		return "Accès à distance (SSH, Bureau à distance…)"
	case "general-server":
		return "Serveur"
	default:
		return "Appareil (type indéterminé)"
	}
}

// frService gives a short plain-French label for an open port/service.
func frService(service string, port int) string {
	switch service {
	case "http":
		return "web"
	case "tls", "https":
		return "web sécurisé"
	case "ssh":
		return "accès distant SSH"
	}
	switch port {
	case 21:
		return "transfert de fichiers FTP"
	case 22:
		return "accès distant SSH"
	case 23:
		return "accès distant Telnet (ancien, non chiffré)"
	case 25, 587:
		return "envoi d'e-mails"
	case 53:
		return "DNS (annuaire de noms)"
	case 80:
		return "web"
	case 110, 143, 993, 995:
		return "réception d'e-mails"
	case 443, 8443:
		return "web sécurisé"
	case 445, 139:
		return "partage de fichiers Windows"
	case 3389:
		return "Bureau à distance (RDP)"
	case 5900:
		return "Bureau à distance (VNC)"
	case 631, 9100:
		return "impression"
	case 3306, 5432, 6379, 27017, 1433:
		return "base de données"
	case 8080:
		return "web (port secondaire)"
	case 8000, 8180, 8888, 3000, 5000:
		return "web"
	case 111:
		return "annuaire RPC (rpcbind)"
	case 512:
		return "exécution à distance rexec (non chiffrée)"
	case 513:
		return "connexion à distance rlogin (non chiffrée)"
	case 514:
		return "commandes à distance rsh (non chiffrées)"
	case 1099:
		return "registre Java RMI"
	case 1524:
		return "interpréteur de commandes ouvert"
	case 2049:
		return "partage de fichiers NFS"
	case 2121:
		return "transfert de fichiers FTP"
	case 3632:
		return "compilation distribuée distcc"
	case 6000:
		return "affichage graphique X11"
	case 6667:
		return "messagerie IRC"
	case 8009:
		return "connecteur Tomcat AJP"
	case 135:
		return "services Windows (RPC)"
	case 389, 636:
		return "annuaire LDAP"
	case 873:
		return "synchronisation rsync"
	case 2375:
		return "Docker (API non protégée)"
	case 3128:
		return "proxy web"
	case 5985, 5986:
		return "administration Windows (WinRM)"
	case 9200:
		return "Elasticsearch"
	case 11211:
		return "cache Memcached"
	case 10000, 9090, 9000:
		return "interface d'administration web"
	case 1521:
		return "base de données Oracle"
	default:
		return "service " + strconv.Itoa(port)
	}
}

// frExplain turns a finding into a short French explanation. It uses the port
// when the target carries one, and falls back to the engine's title.
func frExplain(f finding.Finding) string {
	switch f.Rule {
	case "NETMAP-OPEN-SHELL":
		return f.Title + " — URGENT : isoler la machine et la considérer comme compromise"
	case "NETMAP-KNOWN-BAD-VERSION":
		return f.Title + " — remplacer immédiatement cette version"
	case "NETMAP-END-OF-LIFE":
		return f.Title + " — mettre à jour vers une version maintenue"
	case "NETMAP-REMOTE-EXEC", "NETMAP-CLEARTEXT-ADMIN":
		return f.Title + " — à arrêter ou à restreindre strictement"
	case "NETMAP-OPEN-PORT":
		return f.Title + " — vérifier que ce service est nécessaire"
	}
	exposure := strings.HasPrefix(f.Rule, "NETMAP-EXPOSED") || f.Rule == "NETMAP-CLEARTEXT-FILE" || f.Rule == "NETMAP-FILE-SHARING" ||
		f.Rule == "NETMAP-REMOTE-DESKTOP" || f.Rule == "NETMAP-DATABASE"
	if port, ok := targetPort(f.Target); ok && exposure {
		switch port {
		case 23:
			return "service Telnet exposé (ancien, non chiffré) — à désactiver"
		case 21:
			return "service FTP exposé (souvent non chiffré) — à restreindre"
		case 3389:
			return "Bureau à distance (RDP) exposé — à restreindre au strict nécessaire"
		case 5900:
			return "Bureau à distance (VNC) exposé — à restreindre"
		case 445, 139:
			return "partage de fichiers Windows exposé — à restreindre au réseau local"
		case 3306, 5432, 6379, 27017, 1433:
			return "base de données joignable sur le réseau — à ne pas exposer"
		}
	}
	switch f.Rule {
	case "NETMAP-CLEARTEXT-WEB":
		return "site ou interface web sans chiffrement (http://) : ce qui y est saisi, mots de passe compris, circule en clair — passer en https://"
	case "NETMAP-VERSION-DISCLOSED":
		return "le logiciel annonce son nom et sa version : cela facilite le repérage de ses faiblesses connues — masquer la version et tenir le logiciel à jour"
	case "NETMAP-CERTIFICATE":
		return "certificat de sécurité expiré ou bientôt expiré : les visiteurs verront une alerte et la connexion n'est plus fiable — renouveler le certificat (" + f.Title + ")"
	case "NETMAP-OLD-TLS":
		return "chiffrement dépassé (version TLS ancienne) — n'autoriser que TLS 1.2 et 1.3"
	}
	if t := strings.TrimSpace(f.Title); t != "" {
		return t
	}
	return f.Rule
}

// targetPort extracts the TCP/UDP port from a target like "192.168.1.5:3389/tcp".
func targetPort(target string) (int, bool) {
	s := target
	if i := strings.LastIndex(s, "/"); i >= 0 {
		s = s[:i]
	}
	i := strings.LastIndex(s, ":")
	if i < 0 {
		return 0, false
	}
	p, err := strconv.Atoi(s[i+1:])
	if err != nil || p < 1 || p > 65535 {
		return 0, false
	}
	return p, true
}

func frSeverity(s finding.Severity) string {
	switch s {
	case finding.High:
		return "ÉLEVÉ"
	case finding.Medium:
		return "MOYEN"
	case finding.Low:
		return "FAIBLE"
	default:
		return "INFO"
	}
}

func sevRankFR(s finding.Severity) int {
	switch s {
	case finding.High:
		return 0
	case finding.Medium:
		return 1
	case finding.Low:
		return 2
	default:
		return 3
	}
}

// oneLineFR keeps the operator name to one safe line.
func oneLineFR(s string) string {
	s = strings.Map(func(r rune) rune {
		if r == '\n' || r == '\r' || r == '\t' {
			return ' '
		}
		return r
	}, s)
	s = strings.TrimSpace(s)
	if len(s) > 64 {
		s = s[:64]
	}
	return s
}

// assessPortList renders the checked ports, or the default list.
func assessPortList(ports []int) string {
	if len(ports) == 0 {
		ports = assessPorts
	}
	parts := make([]string, len(ports))
	for i, p := range ports {
		parts[i] = strconv.Itoa(p)
	}
	return strings.Join(parts, ", ")
}

// assessTLSEndpoints lists the address:port pairs that answered in TLS, for
// the certificate and protocol scan the assessment does not do itself.
func assessTLSEndpoints(devs []netmap.Device) []string {
	var out []string
	for _, d := range devs {
		for _, s := range d.Services {
			if s.TLS != nil {
				out = append(out, net.JoinHostPort(d.Address, strconv.Itoa(s.Port)))
			}
		}
	}
	return out
}
