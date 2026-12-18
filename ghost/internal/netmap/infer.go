// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package netmap

import (
	"sort"
	"strconv"
	"strings"
)

// conventionName is the usual service of a port: a hypothesis, never proof.
func conventionName(port int) string {
	switch port {
	case 21, 2121:
		return "ftp"
	case 22:
		return "ssh"
	case 23:
		return "telnet"
	case 25, 465, 587:
		return "smtp"
	case 53:
		return "dns"
	case 80, 8080, 443, 8443:
		return "http"
	case 110, 995:
		return "pop3"
	case 135:
		return "msrpc"
	case 139:
		return "netbios"
	case 143, 993:
		return "imap"
	case 445:
		return "smb"
	case 515, 631, 9100:
		return "printing"
	case 1433:
		return "mssql"
	case 3306:
		return "mysql"
	case 69:
		return "tftp"
	case 111:
		return "rpcbind"
	case 512:
		return "rexec"
	case 513:
		return "rlogin"
	case 514:
		return "rsh"
	case 1099:
		return "java-rmi"
	case 1521:
		return "oracle"
	case 2049:
		return "nfs"
	case 3632:
		return "distccd"
	case 6000, 6001:
		return "x11"
	case 6667, 6697:
		return "irc"
	case 8009:
		return "ajp"
	case 3389:
		return "rdp"
	case 5432:
		return "postgresql"
	case 5900:
		return "vnc"
	case 6379:
		return "redis"
	case 27017:
		return "mongodb"
	}
	return ""
}

var (
	printerWords = []string{"laserjet", "jetdirect", "officejet", "epson", "canon", "brother", "lexmark", "xerox", "kyocera", "ricoh", "konica", "cups", "printer"}
	netWords     = []string{"routeros", "mikrotik", "cisco", "ubiquiti", "unifi", "edgeos", "junos", "juniper", "fortigate", "fortinet", "pfsense", "opnsense", "openwrt", "dd-wrt", "tp-link", "netgear", "d-link", "zyxel", "router", "gateway", "dropbear"}
	webProducts  = []string{"nginx", "apache", "caddy", "lighttpd", "gunicorn", "openresty", "microsoft-iis", "jetty", "tomcat"}
	osWords      = []struct{ word, os string }{
		{"ubuntu", "ubuntu"}, {"debian", "debian"}, {"centos", "centos"}, {"red hat", "rhel"}, {"rhel", "rhel"},
		{"fedora", "fedora"}, {"alpine", "alpine"}, {"freebsd", "freebsd"}, {"openbsd", "openbsd"}, {"netbsd", "netbsd"},
		{"win32", "windows"}, {"win64", "windows"}, {"microsoft", "windows"}, {"windows", "windows"},
		{"routeros", "routeros"}, {"mikrotik", "routeros"}, {"darwin", "macos"}, {"macos", "macos"},
	}
	typeOrder = []string{TypePrinter, TypeNetworkEquipment, TypeDatabase, TypeWindowsHost, TypeMailServer,
		TypeFileTransfer, TypeRemoteAccess, TypeWebServer, TypeGeneralServer}
)

func hasAny(s string, words []string) (string, bool) {
	for _, w := range words {
		if strings.Contains(s, w) {
			return w, true
		}
	}
	return "", false
}

// Infer deduces the probable type of a device and the operating system clues
// from its services (ports, service names, banners, certificate subject). It
// never returns "confirmed": a banner is what a service claims.
func Infer(svcs []Service) (typ, conf string, basis []string, hints []OSHint) {
	score := map[string]int{}
	seen := map[string]bool{}
	add := func(t string, n int, why string) {
		score[t] += n
		if !seen[why] && len(basis) < maxHintsPerDevice {
			seen[why] = true
			basis = append(basis, why)
		}
	}
	osSeen := map[string]bool{}
	hint := func(os, source, c string) {
		k := os + "|" + source
		if !osSeen[k] && len(hints) < maxHintsPerDevice {
			osSeen[k] = true
			hints = append(hints, OSHint{OS: os, Source: source, Confidence: c})
		}
	}
	for _, s := range svcs {
		p := strconv.Itoa(s.Port)
		text := strings.ToLower(s.Banner + " " + s.Version)
		if s.TLS != nil {
			text += " " + strings.ToLower(s.TLS.Subject+" "+s.TLS.Issuer)
		}
		name := s.Service
		if name == "unidentified" || name == "" {
			name = conventionName(s.Port)
		}
		strong := s.Confidence == ConfConfirmed
		switch name {
		case "http", "https":
			n := 2
			if strong {
				n++
			}
			add(TypeWebServer, n, "http service on port "+p)
		case "smtp", "imap", "pop3":
			n := 2
			if strong {
				n++
			}
			add(TypeMailServer, n, name+" service on port "+p)
		case "ftp":
			add(TypeFileTransfer, 2, "ftp service on port "+p)
		case "ssh":
			add(TypeGeneralServer, 1, "ssh service on port "+p)
		case "telnet":
			add(TypeNetworkEquipment, 1, "telnet on port "+p)
			add(TypeRemoteAccess, 1, "telnet on port "+p)
		case "mysql", "postgresql", "mssql", "mongodb", "redis":
			add(TypeDatabase, 3, name+" port "+p)
		case "smb", "netbios", "msrpc":
			add(TypeWindowsHost, 1, name+" port "+p)
			hint("windows", "port "+p, ConfTheoretical)
		case "rdp":
			add(TypeWindowsHost, 2, "rdp port "+p)
			add(TypeRemoteAccess, 1, "rdp port "+p)
			hint("windows", "port "+p, ConfTheoretical)
		case "vnc":
			add(TypeRemoteAccess, 2, "vnc port "+p)
		case "printing":
			add(TypePrinter, 3, "print service port "+p)
		}
		if w, ok := hasAny(text, printerWords); ok {
			add(TypePrinter, 3, "printer clue \""+w+"\" on port "+p)
		}
		if w, ok := hasAny(text, netWords); ok {
			add(TypeNetworkEquipment, 3, "network equipment clue \""+w+"\" on port "+p)
		}
		if w, ok := hasAny(text, webProducts); ok {
			add(TypeWebServer, 1, "web server product \""+w+"\" on port "+p)
		}
		if strings.Contains(text, "microsoft-iis") {
			add(TypeWindowsHost, 2, "IIS server header on port "+p)
		}
		for _, ow := range osWords {
			if strings.Contains(text, ow.word) {
				hint(ow.os, "banner on port "+p, ConfProbable)
			}
		}
	}
	best, top := TypeUnknown, 0
	for _, t := range typeOrder {
		if score[t] > top {
			best, top = t, score[t]
		}
	}
	switch {
	case top >= 3:
		conf = ConfProbable
	case top > 0:
		conf = ConfTheoretical
	default:
		conf = ConfTheoretical
	}
	if basis == nil {
		basis = []string{}
	}
	if hints == nil {
		hints = []OSHint{}
	}
	sort.Strings(basis)
	return best, conf, basis, hints
}
