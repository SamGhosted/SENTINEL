// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package netmap

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/finding"
)

// Rules of the adapter. Every open port gives at least one finding: a port
// the map saw open is never left out of the report (lab correction C14).
const (
	// RuleDevice records a device found on the network (info).
	RuleDevice = "NETMAP-DEVICE"
	// RuleExposedService is kept for the rule catalogue of older reports;
	// services are now classified by the rules below.
	RuleExposedService = "NETMAP-EXPOSED-SERVICE"
	// RuleClearTextAdmin: remote administration without encryption (telnet,
	// rlogin, rsh, rexec): passwords cross the network readable (high).
	RuleClearTextAdmin = "NETMAP-CLEARTEXT-ADMIN"
	// RuleClearTextFile: file transfer without encryption (FTP, TFTP).
	RuleClearTextFile = "NETMAP-CLEARTEXT-FILE"
	// RuleFileSharing: file sharing and remote procedure services (SMB,
	// NetBIOS, NFS, rpcbind, MS-RPC) reachable across the network.
	RuleFileSharing = "NETMAP-FILE-SHARING"
	// RuleRemoteDesktop: remote desktop or display (RDP, VNC, X11).
	RuleRemoteDesktop = "NETMAP-REMOTE-DESKTOP"
	// RuleDatabase: a database or data store reachable across the network.
	RuleDatabase = "NETMAP-DATABASE"
	// RuleRemoteExec: a service that runs work sent by the network (distcc,
	// Java RMI, AJP): a classic path to running commands (high).
	RuleRemoteExec = "NETMAP-REMOTE-EXEC"
	// RuleOpenShell: a command shell answering on a port without any
	// authentication (its greeting is a shell prompt): critical, reported high.
	RuleOpenShell = "NETMAP-OPEN-SHELL"
	// RuleOpenPort: an open port whose service is not recognized, or is not
	// a weakness by itself: listed so that nothing open goes unreported.
	RuleOpenPort = "NETMAP-OPEN-PORT"
	// RuleKnownBadVersion: a software version known to carry a backdoor or
	// a severe published weakness, recognized from its greeting (high).
	RuleKnownBadVersion = "NETMAP-KNOWN-BAD-VERSION"
	// RuleEndOfLife: a software branch its maintainers no longer support.
	RuleEndOfLife = "NETMAP-END-OF-LIFE"
	// RuleClearTextWeb flags a web service answering in clear text (HTTP
	// with no TLS on that port): what is typed there, passwords included,
	// crosses the network readable (low).
	RuleClearTextWeb = "NETMAP-CLEARTEXT-WEB"
	// RuleVersionDisclosed flags a service announcing its software and
	// version (Server header or banner): it tells anyone which known
	// weaknesses to look for (low).
	RuleVersionDisclosed = "NETMAP-VERSION-DISCLOSED"
	// RuleCertificate flags a TLS certificate that has expired (high) or
	// expires within 30 days (medium), as of the map's generation time.
	RuleCertificate = "NETMAP-CERTIFICATE"
	// RuleOldTLS flags a TLS version older than 1.2 (medium).
	RuleOldTLS = "NETMAP-OLD-TLS"
)

// certSoon is the warning horizon for a certificate about to expire.
const certSoon = 30 * 24 * time.Hour

// versionRE recognizes a banner that carries a version number
// ("nginx/1.25.3", "SimpleHTTP/0.6 Python/3.12", "OpenSSH_9.6").
var versionRE = regexp.MustCompile(`[A-Za-z][A-Za-z0-9._-]*[/_ ]v?[0-9]+\.[0-9]+`)

// product is a software GHOST names in its findings. The name is GHOST's
// own; only the version is read from the greeting, and only in a fixed
// shape (digits, letters, dots), so no free text of the target reaches a
// report (§13).
type product struct {
	name string
	re   *regexp.Regexp // first group: the version
}

var products = []product{
	{"vsftpd", regexp.MustCompile(`(?i)vsftpd[ /_(]*v?([0-9][0-9a-z.]{0,15})`)},
	{"ProFTPD", regexp.MustCompile(`(?i)proftpd[ /_]+v?([0-9][0-9a-z.]{0,15})`)},
	{"Pure-FTPd", regexp.MustCompile(`(?i)pure-ftpd[ /_]*v?([0-9][0-9a-z.]{0,15})?`)},
	{"FileZilla Server", regexp.MustCompile(`(?i)filezilla server[ /_]*v?([0-9][0-9a-z.]{0,15})?`)},
	{"OpenSSH", regexp.MustCompile(`(?i)openssh[_ /]([0-9][0-9a-z.]{0,15})`)},
	{"Dropbear", regexp.MustCompile(`(?i)dropbear[_ /]*([0-9][0-9a-z.]{0,15})?`)},
	// Tomcat before Apache: its banner reads "Apache-Coyote/1.1" (lab C32).
	{"Apache Tomcat", regexp.MustCompile(`(?i)(?:tomcat|apache-coyote)(?:/([0-9][0-9a-z.]{0,15}))?`)},
	{"Apache", regexp.MustCompile(`(?i)apache(?:/([0-9][0-9a-z.]{0,15}))?`)},
	{"nginx", regexp.MustCompile(`(?i)nginx(?:/([0-9][0-9a-z.]{0,15}))?`)},
	{"Microsoft IIS", regexp.MustCompile(`(?i)microsoft-iis(?:/([0-9][0-9a-z.]{0,15}))?`)},
	{"lighttpd", regexp.MustCompile(`(?i)lighttpd(?:/([0-9][0-9a-z.]{0,15}))?`)},
	{"Postfix", regexp.MustCompile(`(?i)postfix()`)},
	{"Exim", regexp.MustCompile(`(?i)exim[ /]*([0-9][0-9a-z.]{0,15})?`)},
	{"Sendmail", regexp.MustCompile(`(?i)sendmail[ /]*([0-9][0-9a-z./]{0,15})?`)},
	{"UnrealIRCd", regexp.MustCompile(`(?i)unreal(?:ircd)?[ -]?([0-9][0-9a-z.]{0,15})?`)},
	{"VNC (RFB)", regexp.MustCompile(`^RFB ([0-9]{3}\.[0-9]{3})`)},
	{"MySQL", regexp.MustCompile(`(?i)(?:mysql|mariadb)[ -/]*([0-9][0-9a-z.]{0,15})?`)},
}

// productOf names the software and version a service announces, or "".
func productOf(s Service) string {
	for _, b := range []string{s.Banner, s.Version} {
		if b == "" {
			continue
		}
		for _, p := range products {
			if m := p.re.FindStringSubmatch(b); m != nil {
				if len(m) > 1 && m[1] != "" {
					return p.name + " " + strings.TrimRight(m[1], ".")
				}
				return p.name
			}
		}
	}
	return ""
}

// badVersion is a software release known to be dangerous by itself.
type badVersion struct {
	re    *regexp.Regexp
	title string
}

var badVersions = []badVersion{
	{regexp.MustCompile(`(?i)vsftpd[ /_(]*2\.3\.4\b`), "vsftpd 2.3.4 : version piégée par une porte dérobée (CVE-2011-2523)"},
	{regexp.MustCompile(`(?i)proftpd[ /_]+1\.3\.3c\b`), "ProFTPD 1.3.3c : archive piégée par une porte dérobée (2010)"},
	{regexp.MustCompile(`(?i)unreal(?:ircd)?[ -]?3\.2\.8\.1\b`), "UnrealIRCd 3.2.8.1 : archive piégée par une porte dérobée (CVE-2010-2075)"},
	{regexp.MustCompile(`(?i)proftpd[ /_]+1\.3\.5\b`), "ProFTPD 1.3.5 : copie de fichiers sans authentification (CVE-2015-3306)"},
	{regexp.MustCompile(`(?i)exim[ /]+4\.(?:8[7-9]|9[01])\b`), "Exim 4.87 à 4.91 : exécution de commandes à distance (CVE-2019-10149)"},
}

// endOfLife are software branches their maintainers no longer support.
var endOfLife = []badVersion{
	{regexp.MustCompile(`(?i)apache/(?:1\.|2\.0\.|2\.2\.)`), "Apache 2.2 ou antérieur : branche sans correctifs de sécurité depuis 2017"},
	{regexp.MustCompile(`(?i)openssh[_ /](?:[1-6]\.|7\.[0-3]\b)`), "OpenSSH antérieur à 7.4 : version de plus de dix ans, nombreuses faiblesses publiées"},
	{regexp.MustCompile(`(?i)microsoft-iis/(?:[1-7]\.)`), "IIS 7.5 ou antérieur : système Windows hors support"},
	{regexp.MustCompile(`(?i)nginx/(?:0\.|1\.(?:[0-9]|1[0-9])\.)`), "nginx antérieur à 1.20 : branche sans correctifs de sécurité"},
	{regexp.MustCompile(`(?i)php/(?:[0-7]\.|8\.0\.)`), "PHP 8.0 ou antérieur : branche sans correctifs de sécurité"},
	{regexp.MustCompile(`(?i)vsftpd[ /_(]*(?:1\.|2\.[0-2]\.)`), "vsftpd 2.2 ou antérieur : version très ancienne"},
}

// distroBuild recognizes a banner of a distribution package: "(Ubuntu)",
// "Debian-8ubuntu1", "(Red Hat)", "el8"… The distribution may have
// backported fixes into it.
var distroBuild = regexp.MustCompile(`(?i)\((?:ubuntu|debian|red hat|centos|rocky|almalinux|fedora|suse)\)|debian-[0-9]|[0-9]ubuntu[0-9]|\.el[6-9]\b|deb[0-9]+u[0-9]+`)

// shellPrompt recognizes a greeting that is a command prompt ("root@host:/#",
// "bash-4.2$", "sh-3.2#"): the port hands out a shell.
var shellPrompt = regexp.MustCompile(`(?:^|\s)(?:[a-z_][a-z0-9_-]*@[A-Za-z0-9.-]+:[^ ]*[#$]|(?:ba|z|k)?sh-[0-9.]+[#$])\s*$`)

// derived lists the weaknesses that can be read from what the map already
// observed, without any further traffic: clear-text web, announced version,
// certificate validity, TLS version, dangerous or unsupported versions.
func derived(s Service, generatedAt string) []exposure2 {
	var out []exposure2
	if s.Service == "http" && s.TLS == nil {
		out = append(out, exposure2{RuleClearTextWeb, finding.Low,
			fmt.Sprintf("Site web sans chiffrement (HTTP) sur le port %d", s.Port)})
	}
	text := s.Banner + " " + s.Version
	for _, b := range badVersions {
		if b.re.MatchString(text) {
			out = append(out, exposure2{RuleKnownBadVersion, finding.High, b.title + fmt.Sprintf(" (port %d)", s.Port)})
		}
	}
	for _, b := range endOfLife {
		if b.re.MatchString(text) {
			if distroBuild.MatchString(text) {
				// Lab correction C33: a distribution package keeps its upstream
				// number while the distribution backports the fixes; the
				// number alone proves nothing.
				out = append(out, exposure2{RuleEndOfLife, finding.Low, b.title +
					fmt.Sprintf(" (port %d) ; paquet de distribution, à vérifier par l'analyse des paquets", s.Port)})
				continue
			}
			out = append(out, exposure2{RuleEndOfLife, finding.Medium, b.title + fmt.Sprintf(" (port %d)", s.Port)})
		}
	}
	if versionRE.MatchString(s.Banner) {
		t := fmt.Sprintf("Logiciel et version annoncés sur le port %d", s.Port)
		if p := productOf(s); p != "" {
			t += " : " + p
		}
		out = append(out, exposure2{RuleVersionDisclosed, finding.Low, t})
	}
	if s.TLS != nil {
		if na, err := time.Parse(time.RFC3339, s.TLS.NotAfter); err == nil {
			if now, err := time.Parse(time.RFC3339, generatedAt); err == nil {
				switch {
				case !na.After(now):
					out = append(out, exposure2{RuleCertificate, finding.High,
						fmt.Sprintf("Certificat TLS expiré le %s (port %d)", na.Format("2006-01-02"), s.Port)})
				case na.Sub(now) <= certSoon:
					out = append(out, exposure2{RuleCertificate, finding.Medium,
						fmt.Sprintf("Certificat TLS expirant le %s (port %d)", na.Format("2006-01-02"), s.Port)})
				}
			}
		}
		switch s.TLS.Version {
		case "TLS 1.0", "TLS 1.1", "SSL 3.0":
			out = append(out, exposure2{RuleOldTLS, finding.Medium,
				fmt.Sprintf("Version TLS obsolète %s sur le port %d", s.TLS.Version, s.Port)})
		}
	}
	return out
}

type exposure2 struct {
	rule     string
	severity finding.Severity
	title    string
}

type exposure struct {
	rule     string
	severity finding.Severity
	why      string
}

// exposed is keyed by service name (as identified or by convention).
var exposed = map[string]exposure{
	"telnet":     {RuleClearTextAdmin, finding.High, "administration à distance sans chiffrement"},
	"rexec":      {RuleClearTextAdmin, finding.High, "exécution à distance sans chiffrement (rexec)"},
	"rlogin":     {RuleClearTextAdmin, finding.High, "connexion à distance sans chiffrement (rlogin)"},
	"rsh":        {RuleClearTextAdmin, finding.High, "commandes à distance sans chiffrement (rsh)"},
	"ftp":        {RuleClearTextFile, finding.Medium, "transfert de fichiers sans chiffrement"},
	"tftp":       {RuleClearTextFile, finding.Medium, "transfert de fichiers sans authentification"},
	"smb":        {RuleFileSharing, finding.Medium, "partage de fichiers Windows/Samba"},
	"netbios":    {RuleFileSharing, finding.Medium, "partage de fichiers NetBIOS"},
	"nfs":        {RuleFileSharing, finding.Medium, "partage de fichiers NFS"},
	"rpcbind":    {RuleFileSharing, finding.Medium, "annuaire des services RPC (rpcbind)"},
	"msrpc":      {RuleFileSharing, finding.Medium, "appels de procédure à distance Windows"},
	"rdp":        {RuleRemoteDesktop, finding.Medium, "bureau à distance Windows"},
	"vnc":        {RuleRemoteDesktop, finding.Medium, "bureau à distance VNC"},
	"x11":        {RuleRemoteDesktop, finding.Medium, "affichage graphique X11 ouvert"},
	"mysql":      {RuleDatabase, finding.Medium, "base de données MySQL"},
	"postgresql": {RuleDatabase, finding.Medium, "base de données PostgreSQL"},
	"mssql":      {RuleDatabase, finding.Medium, "base de données SQL Server"},
	"oracle":     {RuleDatabase, finding.Medium, "base de données Oracle"},
	"mongodb":    {RuleDatabase, finding.Medium, "base de données MongoDB"},
	"redis":      {RuleDatabase, finding.Medium, "stockage de données Redis"},
	"distccd":    {RuleRemoteExec, finding.High, "compilation distribuée distcc, qui exécute ce qu'on lui envoie (CVE-2004-2687)"},
	"java-rmi":   {RuleRemoteExec, finding.High, "registre Java RMI, souvent exploitable pour exécuter du code"},
	"ajp":        {RuleRemoteExec, finding.High, "connecteur AJP de Tomcat (lecture de fichiers, CVE-2020-1938)"},
}

// ordinary services are expected on a server: reported through their
// version and protocol, not as an exposure by themselves.
var ordinary = map[string]bool{"ssh": true, "http": true, "https": true, "smtp": true, "dns": true, "pop3": true, "imap": true, "printing": true}

// frConfidence translates a confidence label for titles.
func frConfidence(c string) string {
	switch c {
	case ConfConfirmed:
		return "certain"
	case ConfProbable:
		return "probable"
	case ConfTheoretical:
		return "hypothèse"
	}
	return c
}

// frType translates a device type for titles.
func frType(t string) string {
	switch t {
	case TypeWebServer:
		return "serveur web"
	case TypeMailServer:
		return "serveur de messagerie"
	case TypeFileTransfer:
		return "serveur de fichiers"
	case TypeDatabase:
		return "serveur de bases de données"
	case TypePrinter:
		return "imprimante"
	case TypeNetworkEquipment:
		return "équipement réseau"
	case TypeWindowsHost:
		return "machine Windows"
	case TypeRemoteAccess:
		return "accès à distance"
	case TypeGeneralServer:
		return "serveur"
	}
	return strings.ReplaceAll(t, "-", " ")
}

// Findings is the adapter to the common representation (§13). It reads the
// map this package produced and leaves it untouched. Each device is one info
// finding on its address; each service that is usually not meant to be
// reachable is one finding on "address:port/tcp". Banners are never copied:
// the proof is a pointer into the map and the digest of the entry.
func Findings(evidence []byte) (finding.Batch, error) {
	if len(evidence) == 0 || len(evidence) > maxEvidenceBytes {
		return finding.Batch{}, errors.New("netmap: evidence is empty or too large")
	}
	var m Map
	dec := json.NewDecoder(bytes.NewReader(evidence))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&m); err != nil {
		return finding.Batch{}, fmt.Errorf("netmap: not a network map: %w", err)
	}
	if m.Format != ReportFormat {
		return finding.Batch{}, errors.New("netmap: not a network map")
	}
	sum := sha256.Sum256(evidence)
	repSHA := hex.EncodeToString(sum[:])
	out := []finding.Finding{}
	add := func(target, rule, title string, sev finding.Severity, conf finding.Confidence, ptr string, entry any) error {
		ex, err := json.Marshal(entry)
		if err != nil {
			return err
		}
		fd, err := finding.New(finding.Draft{
			Engine: Name, Technique: Technique, Target: target, Rule: rule, Title: title,
			Severity: sev, Confidence: conf,
			EvidenceOf: finding.Evidence{Ref: finding.Ref(repSHA, ptr), SHA256: finding.Digest(string(ex))},
			ObservedAt: m.GeneratedAt,
		})
		if err != nil {
			return err
		}
		out = append(out, fd)
		return nil
	}
	for di, d := range m.Devices {
		title := "Machine trouvée sur le réseau"
		if d.Type != TypeUnknown {
			title += " : " + frType(d.Type) + " (" + frConfidence(d.TypeConfidence) + ")"
		}
		if err := add(d.Address, RuleDevice, title, finding.Info, finding.Confirmed, fmt.Sprintf("/devices/%d", di), d); err != nil {
			return finding.Batch{}, err
		}
		for si, s := range d.Services {
			name := s.Service
			if name == "unidentified" || name == "" {
				name = conventionName(s.Port)
			}
			// The port is open for certain; what runs there is certain only
			// when the service said so (banner, HTTP, TLS), a hypothesis when
			// it is named after its port.
			conf := finding.Probable
			if s.Confidence == ConfConfirmed {
				conf = finding.Confirmed
			}
			target := fmt.Sprintf("%s:%d/%s", d.Address, s.Port, s.Protocol)
			if strings.Contains(d.Address, ":") {
				target = fmt.Sprintf("[%s]:%d/%s", d.Address, s.Port, s.Protocol)
			}
			ptr := fmt.Sprintf("/devices/%d/services/%d", di, si)
			for _, x := range derived(s, m.GeneratedAt) {
				if err := add(target, x.rule, x.title, x.severity, conf, ptr, s); err != nil {
					return finding.Batch{}, err
				}
			}
			label := name
			if p := productOf(s); p != "" {
				label += ", " + p
			}
			var err error
			switch ex, ok := exposed[name]; {
			case shellPrompt.MatchString(s.Banner):
				err = add(target, RuleOpenShell, fmt.Sprintf("Interpréteur de commandes ouvert sans authentification sur le port %d", s.Port),
					finding.High, finding.Confirmed, ptr, s)
			case ok:
				err = add(target, ex.rule, fmt.Sprintf("Service accessible sur le réseau : %s (%s)", label, ex.why), ex.severity, conf, ptr, s)
			case ordinary[name]:
				// Inventory line: expected on a server, but still listed.
				err = add(target, RuleOpenPort, fmt.Sprintf("Port %d/%s ouvert : %s", s.Port, s.Protocol, label), finding.Info, conf, ptr, s)
			case name == "":
				err = add(target, RuleOpenPort, fmt.Sprintf("Port %d/%s ouvert, service non identifié", s.Port, s.Protocol), finding.Low, finding.Confirmed, ptr, s)
			default:
				err = add(target, RuleOpenPort, fmt.Sprintf("Port %d/%s ouvert : %s", s.Port, s.Protocol, label), finding.Low, conf, ptr, s)
			}
			if err != nil {
				return finding.Batch{}, err
			}
		}
	}
	finding.Sort(out)
	return finding.Batch{Findings: out, Complete: m.Complete}, nil
}
