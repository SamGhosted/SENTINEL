// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package confaudit

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
)

// Network, security and application equipment (evolution E23), read from
// a configuration as the equipment itself exports it (RouterOS "/export",
// pfSense config.xml, Cisco "show running-config", FortiGate "show full-
// configuration", nginx.conf, postgresql.conf with pg_hba.conf). The
// configuration is read, never changed: collected over SSH or the API with
// a read-only account (E2), or imported offline from a backup file.

// Device platforms.
const (
	PlatformMikroTik  = "mikrotik"
	PlatformPfSense   = "pfsense"
	PlatformCiscoIOS  = "cisco-ios"
	PlatformFortiGate = "fortigate"
	PlatformNginx     = "nginx"
	PlatformPostgres  = "postgresql"
)

// DevicePlatforms lists them.
var DevicePlatforms = []string{PlatformMikroTik, PlatformPfSense, PlatformCiscoIOS, PlatformFortiGate, PlatformNginx, PlatformPostgres}

// MaxConfigBytes bounds an imported configuration.
const MaxConfigBytes = 8 << 20

// ImportConfig wraps a configuration file into a collector export (the
// offline path: the equipment cannot be reached, its backup is given).
func ImportConfig(platform, host, config string, at time.Time) (Export, error) {
	ok := false
	for _, p := range DevicePlatforms {
		ok = ok || p == platform
	}
	if !ok {
		return Export{}, fmt.Errorf("confaudit: device platform must be one of %s", strings.Join(DevicePlatforms, ", "))
	}
	if host == "" || len(host) > 255 || strings.ContainsAny(host, " \r\n") {
		return Export{}, errors.New("confaudit: a host name is required")
	}
	if strings.TrimSpace(config) == "" || len(config) > MaxConfigBytes {
		return Export{}, errors.New("confaudit: empty or oversized configuration")
	}
	return Export{Format: CollectFormat, Platform: platform, Host: host, CollectedAt: at.UTC().Format(time.RFC3339),
		Collector: "import:" + platform, Data: map[string]any{"config": config}}, nil
}

// rule is a text check: Fail when Bad matches, or when Need does not.
type rule struct {
	id, platform, domain string
	level                Level
	title, titleFR       string
	refs                 []string
	risk, fix            string
	need                 *regexp.Regexp
	bad                  matcher
	// only: the check applies when this matches (else not applicable).
	only *regexp.Regexp
}

func (r rule) check() Check {
	return Check{ID: r.id, Platform: r.platform, Domain: r.domain, Level: r.level, Title: r.title, TitleFR: r.titleFR, Refs: r.refs,
		Risk: r.risk, Remediation: r.fix, Eval: func(d Data) (Status, string) {
			cfg, _ := d["config"].(string)
			if cfg == "" {
				return Unknown, "configuration not collected"
			}
			if r.only != nil && !r.only.MatchString(cfg) {
				return NotApplicable, "not used on this equipment"
			}
			if r.bad != nil {
				if m := r.bad.FindString(cfg); m != "" {
					return Fail, "trouvé : " + oneLineCfg(m)
				}
			}
			if r.need != nil && !r.need.MatchString(cfg) {
				return Fail, "absent de la configuration"
			}
			return Pass, "conforme"
		}}
}

// secretValue matches a password, secret or hash value in a configuration
// line: it never reaches a report.
var secretValue = regexp.MustCompile(`(?i)(password|secret|passwd|-hash>|psksecret|key)(\s+\d)?(\s*=\s*|\s+|)("[^"]*"|[^\s<]+)`)

func oneLineCfg(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	s = secretValue.ReplaceAllString(s, "$1$2$3***")
	if len(s) > 160 {
		s = s[:160] + "…"
	}
	return s
}

// matcher finds a weak setting; *regexp.Regexp is one.
type matcher interface{ FindString(string) string }

// blockMatch finds an XML element <tag>…</tag> whose body matches every
// pattern in has and does not contain lacks (RE2 has no look-ahead, so the
// element is cut out first).
type blockMatch struct {
	tag   string
	lacks string
	has   []*regexp.Regexp
}

func block(tag, lacks string, has ...string) blockMatch {
	b := blockMatch{tag: tag, lacks: lacks}
	for _, h := range has {
		b.has = append(b.has, re(h))
	}
	return b
}

func (b blockMatch) FindString(cfg string) string {
	open, end := "<"+b.tag+">", "</"+b.tag+">"
	for rest := cfg; ; {
		i := strings.Index(rest, open)
		if i < 0 {
			return ""
		}
		rest = rest[i+len(open):]
		j := strings.Index(rest, end)
		if j < 0 {
			return ""
		}
		body := rest[:j]
		rest = rest[j+len(end):]
		if b.lacks != "" && strings.Contains(body, b.lacks) {
			continue
		}
		ok := true
		for _, h := range b.has {
			ok = ok && h.MatchString(body)
		}
		if ok {
			return open + body + end
		}
	}
}

// matchFunc adapts a function to a matcher.
type matchFunc func(string) string

func (f matchFunc) FindString(s string) string { return f(s) }

var cipherLine = regexp.MustCompile(`(?m)^\s*ssl_ciphers\s+([^;]*);`)

// weakCiphers finds an nginx cipher list enabling a weak suite; excluded
// entries ("!MD5", "-RC4") do not count.
var weakCiphers = matchFunc(func(cfg string) string {
	for _, m := range cipherLine.FindAllStringSubmatch(cfg, -1) {
		for _, c := range strings.Split(strings.Trim(m[1], `"' `), ":") {
			if c == "" || c[0] == '!' || c[0] == '-' {
				continue
			}
			u := strings.ToUpper(c)
			for _, w := range []string{"RC4", "3DES", "DES-CBC", "NULL", "EXPORT", "MD5"} {
				if strings.Contains(u, w) {
					return m[0]
				}
			}
		}
	}
	return ""
})

func re(s string) *regexp.Regexp { return regexp.MustCompile(s) }

const (
	refCISMikroTik = "CIS MikroTik RouterOS Benchmark"
	refMikroTik    = "MikroTik — Securing your router (documentation)"
	refNetgate     = "Netgate — pfSense hardening (documentation)"
	refCISCisco    = "CIS Cisco IOS Benchmark"
	refANSSIAdmin  = "ANSSI — Recommandations relatives à l'administration sécurisée des SI"
	refANSSIRouter = "ANSSI — Recommandations pour la sécurisation des équipements réseau"
	refCISForti    = "CIS Fortinet FortiGate Benchmark"
	refCISNginx    = "CIS NGINX Benchmark"
	refANSSITLS    = "ANSSI — Recommandations de sécurité relatives à TLS"
	refCISPG       = "CIS PostgreSQL Benchmark"
)

func init() {
	var rs []rule
	mt := func(id, domain string, l Level, title, fr string, need *regexp.Regexp, bad matcher, risk, fix string) {
		rs = append(rs, rule{id: "MT-" + id, platform: PlatformMikroTik, domain: domain, level: l, title: title, titleFR: fr, refs: []string{refCISMikroTik, refMikroTik},
			risk: risk, fix: fix, need: need, bad: bad})
	}
	svc := func(name string) *regexp.Regexp {
		// "/ip service" lines: "set telnet disabled=yes"; a service not set disabled stays on (RouterOS default).
		return re(`(?m)^/ip service[\s\S]*?^set ` + name + ` disabled=yes`)
	}
	mt("SVC-TELNET", "network", High, "Telnet service disabled", "Service Telnet désactivé", svc("telnet"), nil,
		"Telnet transmet les identifiants d'administration en clair.", "/ip service set telnet disabled=yes")
	mt("SVC-FTP", "network", High, "FTP service disabled", "Service FTP désactivé", svc("ftp"), nil,
		"Le FTP du routeur transmet identifiants et fichiers en clair.", "/ip service set ftp disabled=yes")
	mt("SVC-WWW", "network", Medium, "HTTP web administration disabled", "Administration web en clair (HTTP) désactivée", svc("www"), nil,
		"L'interface web en HTTP expose les identifiants sur le réseau.", "/ip service set www disabled=yes (utiliser www-ssl avec un certificat)")
	mt("SVC-API", "network", Medium, "Plain API disabled", "API non chiffrée désactivée", svc("api"), nil,
		"L'API sans TLS transmet les identifiants en clair.", "/ip service set api disabled=yes (api-ssl si l'API est nécessaire)")
	mt("SVC-WINBOX-ADDR", "network", High, "Winbox restricted to management addresses", "Winbox limité aux adresses d'administration",
		re(`(?m)^set winbox address=\S+`), nil, "Winbox ouvert à toutes les adresses expose l'administration (faiblesses connues, force brute).",
		"/ip service set winbox address=10.0.99.0/24 (le réseau d'administration)")
	mt("SVC-SSH-ADDR", "network", Medium, "SSH restricted to management addresses", "SSH limité aux adresses d'administration",
		re(`(?m)^set ssh address=\S+`), nil, "SSH ouvert à toutes les adresses permet les essais de mots de passe depuis partout.", "/ip service set ssh address=10.0.99.0/24")
	mt("ADMIN-DEFAULT", "identity", High, "Default admin account renamed", "Compte « admin » par défaut renommé", nil, re(`(?m)^(add|set) .*name=admin(\s|$)`),
		"Le nom « admin » est le premier essayé par les robots de force brute.", "/user add name=<nom> group=full password=<long> ; puis /user remove admin")
	mt("MAC-SERVER", "network", Medium, "MAC telnet server disabled", "Serveur MAC-Telnet désactivé", re(`(?m)^/tool mac-server\s*\nset allowed-interface-list=none`), nil,
		"MAC-Telnet permet d'administrer le routeur depuis n'importe quel voisin de couche 2.", "/tool mac-server set allowed-interface-list=none")
	mt("MAC-WINBOX", "network", Medium, "MAC Winbox disabled", "Winbox par adresse MAC désactivé", re(`(?m)^/tool mac-server mac-winbox\s*\nset allowed-interface-list=none`), nil,
		"Winbox par MAC contourne le filtrage IP.", "/tool mac-server mac-winbox set allowed-interface-list=none")
	mt("NEIGHBOR", "network", Low, "Neighbour discovery limited", "Découverte des voisins limitée aux interfaces internes", re(`(?m)^set discover-interface-list=(none|LAN|MGMT)`), nil,
		"La découverte des voisins annonce le modèle et la version à tout le réseau.", "/ip neighbor discovery-settings set discover-interface-list=none")
	mt("BTEST", "network", Low, "Bandwidth test server disabled", "Serveur de test de débit désactivé", re(`(?m)^/tool bandwidth-server\s*\nset .*enabled=no`), nil,
		"Le serveur de test de débit peut servir à saturer le lien.", "/tool bandwidth-server set enabled=no")
	mt("DNS-REMOTE", "network", High, "DNS not open to remote requests", "Résolveur DNS non ouvert aux requêtes extérieures", nil, re(`(?m)^/ip dns\s*\nset .*allow-remote-requests=yes`),
		"Un résolveur ouvert sert aux attaques par amplification si le pare-feu ne le protège pas.", "/ip dns set allow-remote-requests=no (ou filtrer le port 53 en entrée sur le WAN)")
	mt("SOCKS", "network", High, "SOCKS proxy disabled", "Proxy SOCKS désactivé", nil, re(`(?m)^/ip socks\s*\nset .*enabled=yes`),
		"Un proxy SOCKS actif est souvent laissé par un programme malveillant pour relayer du trafic.", "/ip socks set enabled=no")
	mt("PROXY", "network", Medium, "Web proxy disabled", "Proxy web désactivé", nil, re(`(?m)^/ip proxy\s*\nset .*enabled=yes`),
		"Un proxy ouvert relaie le trafic d'inconnus.", "/ip proxy set enabled=no")
	mt("UPNP", "network", Medium, "UPnP disabled", "UPnP désactivé", nil, re(`(?m)^/ip upnp\s*\nset .*enabled=yes`),
		"UPnP laisse n'importe quel appareil interne ouvrir des ports vers Internet.", "/ip upnp set enabled=no")
	mt("ROMON", "network", Low, "RoMON disabled", "RoMON désactivé", nil, re(`(?m)^/tool romon\s*\nset .*enabled=yes`),
		"RoMON donne un accès d'administration de proche en proche, hors du filtrage IP.", "/tool romon set enabled=no")
	mt("FW-INPUT-DROP", "network", Critical, "Input chain ends with a drop rule", "Le pare-feu refuse par défaut ce qui vise le routeur", re(`(?m)^add action=drop chain=input`), nil,
		"Sans règle de refus en entrée, tous les services du routeur sont joignables depuis Internet.", "/ip firewall filter add chain=input action=drop in-interface-list=!LAN comment=\"refus par défaut\"")
	mt("LOG-REMOTE", "logging", Medium, "Logs sent to a remote server", "Journaux envoyés vers un serveur central", re(`(?m)target=remote`), nil,
		"Les journaux restés sur le routeur disparaissent au redémarrage et s'effacent facilement.", "/system logging action set remote remote=<GHOST> ; /system logging add action=remote topics=info,warning,error")
	mt("NTP", "logging", Low, "NTP client enabled", "Heure synchronisée (NTP)", re(`(?m)^/system ntp client\s*\nset .*enabled=yes`), nil,
		"Sans heure juste, les journaux ne se recoupent pas pendant une investigation.", "/system ntp client set enabled=yes servers=<serveurs NTP>")
	mt("SSH-STRONG", "data", Medium, "SSH strong cryptography", "SSH avec chiffrement fort", re(`(?m)^/ip ssh\s*\nset .*strong-crypto=yes`), nil,
		"Des algorithmes SSH anciens affaiblissent la protection des sessions d'administration.", "/ip ssh set strong-crypto=yes")

	pf := func(id, domain string, l Level, title, fr string, need *regexp.Regexp, bad matcher, risk, fix string) {
		rs = append(rs, rule{id: "PF-" + id, platform: PlatformPfSense, domain: domain, level: l, title: title, titleFR: fr, refs: []string{refNetgate, refANSSIRouter},
			risk: risk, fix: fix, need: need, bad: bad})
	}
	pf("WEBGUI-HTTPS", "data", High, "Web GUI over HTTPS", "Interface web en HTTPS", re(`<webgui>[\s\S]*?<protocol>https</protocol>`), nil,
		"L'interface d'administration en HTTP expose les identifiants.", "System > Advanced > Admin Access : Protocol HTTPS")
	pf("SSH-KEYONLY", "identity", Medium, "SSH by key only", "SSH par clé uniquement", nil, block("ssh", "sshdkeyonly", "<enable>enabled</enable>"),
		"SSH par mot de passe permet les essais de force brute.", "System > Advanced > Secure Shell : SSHd Key Only = Public Key Only")
	pf("ADMIN-DEFAULT", "identity", Medium, "Default admin account renamed or disabled", "Compte « admin » par défaut renommé ou désactivé", nil,
		block("user", "<disabled", `^\s*<name>admin</name>`), "Le compte « admin » est le premier essayé.", "System > User Manager : créer un administrateur nominatif, désactiver « admin »")
	pf("PASSWORD-HASH", "identity", Medium, "Passwords stored with bcrypt", "Mots de passe stockés en bcrypt", nil, re(`<md5-hash>`),
		"Des empreintes MD5 se cassent rapidement si la configuration fuit.", "Changer les mots de passe des comptes concernés (pfSense les réenregistre en bcrypt)")
	pf("RULE-ANYANY", "network", Critical, "No pass rule from any to any", "Aucune règle « tout vers tout » autorisée", nil,
		block("rule", "<disabled", `<type>pass</type>`, `<source>\s*<any\s*/>\s*</source>\s*<destination>\s*<any\s*/>\s*</destination>`),
		"Une règle « any/any » annule le filtrage de l'interface.", "Firewall > Rules : remplacer la règle par des règles limitées aux flux nécessaires")
	pf("WAN-ADMIN", "network", Critical, "Administration not reachable from WAN", "Administration non joignable depuis Internet", nil,
		block("rule", "<disabled", `<interface>wan</interface>`, `<type>pass</type>`, `<destination>\s*<network>\(self\)</network>`),
		"L'interface d'administration exposée sur Internet est une cible prioritaire.", "Firewall > Rules > WAN : retirer l'accès à « This Firewall » ; administrer par VPN")
	pf("SYSLOG", "logging", Medium, "Remote syslog", "Journaux envoyés vers un serveur central", re(`<syslog>[\s\S]*?<remoteserver>\S+</remoteserver>`), nil,
		"Sans journaux centralisés, une intrusion sur le pare-feu passe inaperçue.", "Status > System Logs > Settings : Remote Logging vers GHOST")
	pf("LOG-BLOCK", "logging", Low, "Default block rule logged", "Refus par défaut journalisé", nil, re(`<nologdefaultblock\s*/?>`),
		"Les tentatives refusées ne laissent pas de trace.", "Status > System Logs > Settings : Log packets matched from the default block rules")
	pf("NTP", "logging", Low, "Time servers configured", "Heure synchronisée (NTP)", re(`<timeservers>\S+</timeservers>`), nil,
		"Sans heure juste, les journaux ne se recoupent pas.", "System > General Setup : Timeservers")
	pf("BLOCKPRIV", "network", Medium, "Private networks blocked on WAN", "Réseaux privés bloqués sur le WAN", re(`<wan>[\s\S]*?<blockpriv\s*/?>`), nil,
		"Des paquets usurpant des adresses privées entrent par Internet.", "Interfaces > WAN : Block private networks")
	pf("BLOCKBOGONS", "network", Low, "Bogon networks blocked on WAN", "Réseaux non attribués bloqués sur le WAN", re(`<wan>[\s\S]*?<blockbogons\s*/?>`), nil,
		"Des adresses non attribuées (usurpées) entrent par Internet.", "Interfaces > WAN : Block bogon networks")
	pf("DNS-REBIND", "network", Medium, "DNS rebinding check kept", "Protection contre le « DNS rebinding » active", nil, re(`<nodnsrebindcheck\s*/?>`),
		"Sans cette protection, une page web peut atteindre l'interface d'administration depuis le navigateur d'un utilisateur.", "System > Advanced > Admin Access : décocher « Disable DNS Rebinding Checks »")
	pf("HTTP-REFERER", "network", Medium, "HTTP referer check kept", "Contrôle de l'origine des requêtes d'administration actif", nil, re(`<nohttpreferercheck\s*/?>`),
		"Sans ce contrôle, une requête forgée depuis un autre site peut modifier la configuration.", "System > Advanced > Admin Access : décocher « Disable HTTP_REFERER enforcement »")
	pf("SNMP-PUBLIC", "identity", High, "No default SNMP community", "Pas de communauté SNMP par défaut", nil, re(`<rocommunity>(public|private)</rocommunity>`),
		"La communauté « public » donne à tous la lecture de la configuration réseau.", "Services > SNMP : communauté longue et aléatoire, ou SNMP désactivé")
	pf("UPNP", "network", Medium, "UPnP disabled", "UPnP désactivé", nil, block("upnp", "", `<enable\s*/?>`),
		"UPnP laisse les appareils internes ouvrir des ports vers Internet.", "Services > UPnP & NAT-PMP : désactiver")
	pf("WEBGUI-LOGIN-ALERT", "identity", Low, "Login protection enabled", "Protection contre la force brute active", nil, re(`<sshguard_threshold>0</sshguard_threshold>`),
		"Sans blocage, les essais de mots de passe sont illimités.", "System > Advanced > Admin Access : Login Protection, seuil 30")

	ci := func(id, domain string, l Level, title, fr string, need *regexp.Regexp, bad matcher, risk, fix string) {
		rs = append(rs, rule{id: "IOS-" + id, platform: PlatformCiscoIOS, domain: domain, level: l, title: title, titleFR: fr, refs: []string{refCISCisco, refANSSIRouter},
			risk: risk, fix: fix, need: need, bad: bad})
	}
	ci("PWD-ENCRYPT", "data", Medium, "Password encryption service", "Mots de passe masqués dans la configuration", re(`(?m)^service password-encryption`), nil,
		"Les mots de passe en clair dans la configuration sont lisibles par quiconque la voit.", "service password-encryption")
	ci("ENABLE-SECRET", "identity", High, "enable secret instead of enable password", "Mot de passe privilégié protégé (enable secret)", re(`(?m)^enable (algorithm-type \S+ )?secret`), re(`(?m)^enable password `),
		"« enable password » est stocké de façon réversible.", "no enable password ; enable algorithm-type scrypt secret <secret>")
	ci("USER-SECRET", "identity", High, "Local users with secret", "Comptes locaux protégés (secret)", nil, re(`(?m)^username \S+ (privilege \d+ )?password `),
		"Un mot de passe de type 7 se décode instantanément.", "username <nom> algorithm-type scrypt secret <secret>")
	ci("SSH-V2", "data", High, "SSH version 2", "SSH version 2 uniquement", re(`(?m)^ip ssh version 2`), nil,
		"SSH version 1 présente des faiblesses connues.", "ip ssh version 2")
	ci("VTY-TELNET", "network", High, "No telnet on VTY lines", "Pas de Telnet sur les lignes d'administration", nil, re(`(?m)^ transport input (all|telnet|telnet ssh|ssh telnet)`),
		"Telnet transmet les identifiants en clair.", "line vty 0 15 ; transport input ssh")
	ci("VTY-ACL", "network", High, "VTY access restricted by ACL", "Lignes d'administration limitées par une liste d'accès", re(`(?m)^ access-class \S+ in`), nil,
		"Sans liste d'accès, n'importe quelle adresse peut tenter de se connecter.", "access-list 10 permit 10.0.99.0 0.0.0.255 ; line vty 0 15 ; access-class 10 in")
	ci("HTTP-SERVER", "network", Medium, "HTTP server disabled", "Serveur HTTP désactivé", nil, re(`(?m)^ip http server`),
		"Le serveur web d'administration en clair expose les identifiants.", "no ip http server")
	ci("SNMP-COMMUNITY", "identity", High, "No default SNMP community", "Pas de communauté SNMP par défaut", nil, re(`(?m)^snmp-server community (public|private)`),
		"Les communautés par défaut donnent la lecture (voire l'écriture) de la configuration.", "no snmp-server community public ; SNMPv3 authPriv")
	ci("LOG-HOST", "logging", Medium, "Remote logging", "Journaux envoyés vers un serveur central", re(`(?m)^logging (host )?\d+\.\d+\.\d+\.\d+`), nil,
		"Les journaux restés sur l'équipement sont perdus au redémarrage.", "logging host <GHOST> ; logging trap informational")
	ci("TIMESTAMPS", "logging", Low, "Log timestamps", "Journaux horodatés", re(`(?m)^service timestamps log datetime`), nil,
		"Sans horodatage, les journaux ne se recoupent pas.", "service timestamps log datetime msec localtime show-timezone")
	ci("NTP", "logging", Low, "NTP server", "Heure synchronisée (NTP)", re(`(?m)^ntp server `), nil,
		"Sans heure juste, l'investigation est faussée.", "ntp server <serveur>")
	ci("EXEC-TIMEOUT", "identity", Medium, "Idle session timeout", "Sessions inactives fermées", nil, re(`(?m)^ exec-timeout 0( 0)?\s*$`),
		"Une session d'administration ouverte et oubliée reste utilisable.", "line vty 0 15 ; exec-timeout 10 0")
	ci("AAA", "identity", Medium, "AAA new-model", "Authentification centralisée (AAA)", re(`(?m)^aaa new-model`), nil,
		"Sans AAA, pas de comptes nominatifs ni de journal des commandes.", "aaa new-model ; aaa authentication login default group tacacs+ local")
	ci("LOGIN-BLOCK", "identity", Medium, "Login brute-force protection", "Protection contre la force brute", re(`(?m)^login block-for `), nil,
		"Les essais de mots de passe sont illimités.", "login block-for 120 attempts 5 within 60")
	ci("BANNER", "identity", Low, "Legal login banner", "Bannière d'avertissement légal", re(`(?m)^banner (login|motd) `), nil,
		"Sans avertissement, les poursuites contre un accès non autorisé sont plus difficiles.", "banner login ^Accès réservé aux personnes autorisées.^")
	ci("SOURCE-ROUTE", "network", Low, "IP source routing disabled", "Routage par la source désactivé", re(`(?m)^no ip source-route`), nil,
		"Le routage par la source permet de contourner le filtrage.", "no ip source-route")
	ci("SERVICE-PAD", "network", Low, "PAD service disabled", "Service PAD désactivé", re(`(?m)^no service pad`), nil,
		"Un service inutile élargit la surface d'attaque.", "no service pad")

	fg := func(id, domain string, l Level, title, fr string, need *regexp.Regexp, bad matcher, risk, fix string) {
		rs = append(rs, rule{id: "FG-" + id, platform: PlatformFortiGate, domain: domain, level: l, title: title, titleFR: fr, refs: []string{refCISForti, refANSSIRouter},
			risk: risk, fix: fix, need: need, bad: bad})
	}
	fg("ALLOWACCESS-TELNET", "network", High, "No telnet administration", "Pas d'administration Telnet", nil, re(`(?m)set allowaccess [^\n]*\btelnet\b`),
		"Telnet transmet les identifiants en clair.", "config system interface ; edit <port> ; set allowaccess https ssh ping")
	fg("ALLOWACCESS-HTTP", "network", Medium, "No HTTP administration", "Pas d'administration en HTTP", nil, re(`(?m)set allowaccess [^\n]*\bhttp\b`),
		"L'administration en HTTP expose les identifiants.", "retirer http de set allowaccess ; config system global ; set admin-https-redirect enable")
	fg("POLICY-ANY", "network", Critical, "No accept policy all to all", "Aucune règle « tout vers tout » autorisée", nil,
		re(`(?m)set srcaddr "all"\s*\n\s*set dstaddr "all"\s*\n(?:\s*set [^\n]*\n)*?\s*set action accept\s*\n(?:\s*set [^\n]*\n)*?\s*set service "ALL"`),
		"Une règle any/any annule le filtrage.", "config firewall policy : remplacer par des règles limitées aux flux nécessaires")
	fg("LOGTRAFFIC", "logging", Medium, "Traffic logging enabled", "Journalisation du trafic active", nil, re(`(?m)set logtraffic disable`),
		"Une règle sans journalisation ne laisse aucune trace.", "config firewall policy ; edit <id> ; set logtraffic all")
	fg("SYSLOG", "logging", Medium, "Remote syslog", "Journaux envoyés vers un serveur central", re(`(?m)config log syslogd setting\s*\n\s*set status enable`), nil,
		"Sans journaux centralisés, une intrusion passe inaperçue.", "config log syslogd setting ; set status enable ; set server <GHOST>")
	fg("ADMINTIMEOUT", "identity", Low, "Admin idle timeout", "Sessions d'administration fermées après inactivité", nil, re(`(?m)set admintimeout ([3-9]\d|\d{3,})\b`),
		"Une session d'administration oubliée reste utilisable.", "config system global ; set admintimeout 10")
	fg("LOCKOUT", "identity", Medium, "Admin lockout threshold", "Verrouillage après des échecs de connexion", re(`(?m)set admin-lockout-threshold [1-5]\b`), nil,
		"Les essais de mots de passe sont illimités.", "config system global ; set admin-lockout-threshold 3 ; set admin-lockout-duration 300")
	fg("STRONG-CRYPTO", "data", Medium, "Strong cryptography", "Chiffrement fort imposé", re(`(?m)set strong-crypto enable`), nil,
		"Des algorithmes anciens restent acceptés pour l'administration.", "config system global ; set strong-crypto enable")
	fg("NTP", "logging", Low, "NTP synchronisation", "Heure synchronisée (NTP)", re(`(?m)config system ntp\s*\n\s*set ntpsync enable`), nil,
		"Sans heure juste, les journaux ne se recoupent pas.", "config system ntp ; set ntpsync enable")

	ng := func(id, domain string, l Level, title, fr string, need *regexp.Regexp, bad matcher, risk, fix string) {
		rs = append(rs, rule{id: "NGX-" + id, platform: PlatformNginx, domain: domain, level: l, title: title, titleFR: fr, refs: []string{refCISNginx, refANSSITLS},
			risk: risk, fix: fix, need: need, bad: bad})
	}
	ng("TOKENS", "hardening", Low, "server_tokens off", "Version de nginx masquée", re(`(?m)^\s*server_tokens\s+off;`), nil,
		"La version affichée aide à choisir une faiblesse connue.", "server_tokens off;")
	ng("TLS-OLD", "data", High, "No TLS 1.0 or 1.1", "Pas de TLS 1.0 ni 1.1", nil, re(`(?m)^\s*ssl_protocols[^;]*\bTLSv1(\.1)?\b[^.\d]`),
		"TLS 1.0 et 1.1 sont dépréciés (RFC 8996).", "ssl_protocols TLSv1.2 TLSv1.3;")
	ng("CIPHERS", "data", Medium, "No weak ciphers", "Pas d'algorithmes de chiffrement faibles", nil, weakCiphers,
		"Des algorithmes faibles permettent de déchiffrer les échanges.", "ssl_ciphers HIGH:!aNULL:!MD5:!3DES:!RC4;")
	ng("AUTOINDEX", "data", Medium, "Directory listing off", "Liste des fichiers des répertoires désactivée", nil, re(`(?m)^\s*autoindex\s+on;`),
		"La liste des fichiers expose des sauvegardes ou des fichiers de configuration.", "autoindex off;")
	ng("HSTS", "data", Medium, "HSTS header", "En-tête HSTS", re(`(?mi)add_header\s+Strict-Transport-Security`), nil,
		"Sans HSTS, une première connexion peut être détournée vers HTTP.", "add_header Strict-Transport-Security \"max-age=31536000; includeSubDomains\" always;")
	ng("NOSNIFF", "hardening", Low, "X-Content-Type-Options", "En-tête X-Content-Type-Options", re(`(?mi)add_header\s+X-Content-Type-Options\s+"?nosniff`), nil,
		"Le navigateur peut interpréter un fichier comme du script.", "add_header X-Content-Type-Options nosniff always;")
	ng("FRAMES", "hardening", Low, "Framing restricted", "Intégration dans un cadre limitée", re(`(?mi)add_header\s+(X-Frame-Options|Content-Security-Policy)`), nil,
		"Le site peut être intégré dans une page piégée (clickjacking).", "add_header Content-Security-Policy \"frame-ancestors 'self'\" always;")
	ng("HTTPS-REDIRECT", "data", Medium, "HTTP redirected to HTTPS", "Redirection de HTTP vers HTTPS", re(`(?m)return\s+30[18]\s+https://`), nil,
		"Un site encore servi en HTTP expose les sessions.", "server { listen 80; return 301 https://$host$request_uri; }")
	ng("ACCESS-LOG", "logging", Medium, "Access log kept", "Journal des accès conservé", nil, re(`(?m)^\s*access_log\s+off;`),
		"Sans journal des accès, une attaque web ne laisse pas de trace.", "access_log /var/log/nginx/access.log;")

	pg := func(id, domain string, l Level, title, fr string, need *regexp.Regexp, bad matcher, risk, fix string) {
		rs = append(rs, rule{id: "PG-" + id, platform: PlatformPostgres, domain: domain, level: l, title: title, titleFR: fr, refs: []string{refCISPG},
			risk: risk, fix: fix, need: need, bad: bad})
	}
	pg("LISTEN", "network", Medium, "Not listening on every address", "Écoute limitée aux adresses nécessaires", nil, re(`(?m)^\s*listen_addresses\s*=\s*'\*'`),
		"La base est joignable depuis tous les réseaux de la machine.", "listen_addresses = 'localhost,10.0.1.5'")
	pg("SSL", "data", High, "SSL on", "Connexions chiffrées (SSL) actives", re(`(?m)^\s*ssl\s*=\s*on`), nil,
		"Sans chiffrement, requêtes et identifiants circulent en clair.", "ssl = on (avec certificat) ; hostssl dans pg_hba.conf")
	pg("SCRAM", "identity", Medium, "SCRAM password encryption", "Mots de passe stockés en SCRAM-SHA-256", re(`(?m)^\s*password_encryption\s*=\s*'?scram-sha-256`), nil,
		"MD5 est faible pour stocker les mots de passe.", "password_encryption = 'scram-sha-256' puis changer les mots de passe")
	pg("HBA-TRUST", "identity", Critical, "No trust authentication", "Aucune connexion sans mot de passe (trust)", nil, re(`(?m)^\s*(host|hostssl|local)\s+\S+\s+\S+\s+(\S+\s+)?trust\b`),
		"« trust » laisse entrer sans mot de passe.", "remplacer trust par scram-sha-256 dans pg_hba.conf")
	pg("HBA-ANY", "network", High, "No access from any address", "Pas d'accès depuis n'importe quelle adresse", nil, re(`(?m)^\s*host\S*\s+all\s+all\s+(0\.0\.0\.0/0|::/0)`),
		"La base accepte des connexions de tout Internet.", "limiter les adresses dans pg_hba.conf au serveur d'application")
	pg("HBA-MD5", "identity", Low, "No md5 method", "Pas de méthode md5", nil, re(`(?m)^\s*host\S*\s+\S+\s+\S+\s+\S+\s+md5\b`),
		"La méthode md5 est dépréciée.", "remplacer md5 par scram-sha-256 dans pg_hba.conf")
	pg("LOG-CONNECTIONS", "logging", Medium, "Connections logged", "Connexions journalisées", re(`(?m)^\s*log_connections\s*=\s*on`), nil,
		"Sans journal des connexions, un accès non autorisé passe inaperçu.", "log_connections = on")
	pg("LOG-DISCONNECTIONS", "logging", Low, "Disconnections logged", "Déconnexions journalisées", re(`(?m)^\s*log_disconnections\s*=\s*on`), nil,
		"La durée des sessions n'est pas connue.", "log_disconnections = on")
	pg("LOGGING-COLLECTOR", "logging", Low, "Logging collector on", "Collecte des journaux active", re(`(?m)^\s*logging_collector\s*=\s*on`), nil,
		"Les journaux ne sont pas conservés dans des fichiers.", "logging_collector = on")
	for _, r := range rs {
		register(r.check())
	}
}
