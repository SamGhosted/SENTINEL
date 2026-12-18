// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package connect

import (
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Network logs (B12): firewalls (pfSense/OPNsense filterlog, Fortigate,
// MikroTik), DNS (BIND query log, dnsmasq), VPN (OpenVPN) and web proxy
// (Squid). Each format reads one line, with or without its syslog header.
// Formats that do not name the device need host= (the asset identifier).
const (
	FormatFilterlog Format = "filterlog" // pfSense / OPNsense packet filter
	FormatFortigate Format = "fortigate" // Fortigate key=value log
	FormatMikroTik  Format = "mikrotik"  // MikroTik RouterOS firewall log
	FormatDNS       Format = "dns"       // BIND query log or dnsmasq
	FormatOpenVPN   Format = "openvpn"   // OpenVPN server log
	FormatSquid     Format = "squid"     // Squid native access.log
)

// NeedsHost reports whether a file of this format needs host=.
func NeedsHost(f Format) bool {
	switch f {
	case FormatZeek, FormatK8sAudit, FormatFilterlog, FormatMikroTik, FormatDNS, FormatOpenVPN, FormatSquid:
		return true
	}
	return false
}

func protoPorts(e *v1, proto, sp, dp string) {
	e.Attrs["proto"] = token(proto)
	if n, err := strconv.Atoi(sp); err == nil {
		e.SrcPort = port(n)
	}
	if n, err := strconv.Atoi(dp); err == nil {
		e.DstPort = port(n)
	}
}

// adaptFilterlog reads pfSense/OPNsense "filterlog" CSV.
func adaptFilterlog(raw []byte, c Context) ([]byte, bool) {
	line := string(raw)
	if i := strings.Index(line, "filterlog"); i >= 0 {
		if j := strings.Index(line[i:], ": "); j >= 0 {
			line = line[i+j+2:]
		}
	}
	f := strings.Split(strings.TrimSpace(line), ",")
	if len(f) < 17 || c.Host == "" {
		return nil, false
	}
	e := v1{Time: stamp(c.Now), Kind: "network", Action: "net.firewall." + token(f[6]), Host: c.Host,
		Attrs: map[string]string{"interface": field(f[4]), "direction": token(f[7]), "rule": field(f[3])}}
	switch f[6] {
	case "pass":
		e.Outcome = "success"
	case "block", "reject":
		e.Outcome = "failure"
	default:
		return nil, false
	}
	var proto, src, dst string
	var rest []string
	switch f[8] {
	case "4":
		if len(f) < 20 {
			return nil, false
		}
		proto, src, dst, rest = f[16], f[18], f[19], f[20:]
	case "6":
		if len(f) < 17 {
			return nil, false
		}
		proto, src, dst, rest = f[12], f[15], f[16], f[17:]
	default:
		return nil, false
	}
	e.SrcIP, e.DstIP = ipOf(src), ipOf(dst)
	if e.SrcIP == "" || e.DstIP == "" {
		return nil, false
	}
	sp, dp := "", ""
	if (proto == "tcp" || proto == "udp") && len(rest) >= 2 {
		sp, dp = rest[0], rest[1]
	}
	protoPorts(&e, proto, sp, dp)
	return e.marshal()
}

var kvRE = regexp.MustCompile(`([a-z_]+)=("(?:[^"]*)"|[^ ]*)`)

// adaptFortigate reads a Fortigate key=value log line.
func adaptFortigate(raw []byte, c Context) ([]byte, bool) {
	kv := map[string]string{}
	for _, m := range kvRE.FindAllStringSubmatch(string(raw), -1) {
		kv[m[1]] = strings.Trim(m[2], `"`)
	}
	if kv["type"] == "" || kv["logid"] == "" {
		return nil, false
	}
	host := strings.ToLower(kv["devname"])
	if host == "" {
		host = c.Host
	}
	t := c.Now
	if v, err := time.Parse("2006-01-02 15:04:05", kv["date"]+" "+kv["time"]); err == nil {
		t = v
	}
	e := v1{ID: "", Time: stamp(t), Kind: "network", Host: field(host), User: field(kv["user"]), SrcIP: ipOf(kv["srcip"]), DstIP: ipOf(kv["dstip"]),
		Message: message(kv["msg"]), Attrs: map[string]string{"logid": field(kv["logid"]), "subtype": token(kv["subtype"]), "service": field(kv["service"])}}
	act := strings.ToLower(kv["action"])
	switch {
	case kv["type"] == "traffic":
		e.Action = "net.firewall." + token(act)
	case kv["subtype"] == "vpn":
		e.Kind, e.Action = "auth", "vpn."+token(act)
		if r := kv["remip"]; r != "" {
			e.SrcIP = ipOf(r)
		}
	case kv["type"] == "utm" || kv["type"] == "attack":
		e.Kind, e.Action = "system", "edr.detection"
		e.Attrs["edr_detection"] = field(kv["attack"] + kv["virus"] + kv["msg"])
		e.Attrs["edr_severity"] = token(kv["level"])
	default:
		e.Kind, e.Action = "system", "device.event"
	}
	switch act {
	case "accept", "close", "tunnel-up", "login", "pass", "timeout":
		e.Outcome = "success"
	case "deny", "drop", "block", "blocked", "tunnel-down", "negotiate-error":
		e.Outcome = "failure"
	default:
		e.Outcome = "unknown"
	}
	if kv["status"] == "failure" {
		e.Outcome = "failure"
	}
	if e.Kind == "network" {
		protoPorts(&e, protoNum(kv["proto"]), kv["srcport"], kv["dstport"])
	}
	return e.marshal()
}

func protoNum(n string) string {
	if v, err := strconv.Atoi(n); err == nil && v >= 0 && v < 256 {
		return protoName(byte(v))
	}
	return n
}

var mikrotikRE = regexp.MustCompile(`(?i)proto ([a-z0-9]+)[^,]*, \[?([0-9a-f.:]+?)\]?(?::(\d+))?->\[?([0-9a-f.:]+?)\]?(?::(\d+))?, len`)

// adaptMikroTik reads a RouterOS firewall log line ("… proto TCP (SYN),
// 203.0.113.9:4000->10.0.0.1:22, len 60"). The verdict comes from the log
// prefix set on the rule (containing drop, reject or accept).
func adaptMikroTik(raw []byte, c Context) ([]byte, bool) {
	line := string(raw)
	m := mikrotikRE.FindStringSubmatch(line)
	if m == nil || c.Host == "" {
		return nil, false
	}
	low := strings.ToLower(line)
	act, outcome := "log", "unknown"
	switch {
	case strings.Contains(low, "drop") || strings.Contains(low, "reject"):
		act, outcome = "block", "failure"
	case strings.Contains(low, "accept"):
		act, outcome = "pass", "success"
	}
	e := v1{Time: stamp(c.Now), Kind: "network", Action: "net.firewall." + act, Outcome: outcome, Host: c.Host,
		SrcIP: ipOf(m[2]), DstIP: ipOf(m[4]), Attrs: map[string]string{}}
	if e.SrcIP == "" || e.DstIP == "" {
		return nil, false
	}
	if i := strings.Index(low, "in:"); i >= 0 {
		e.Attrs["interface"] = field(strings.Fields(line[i+3:])[0])
	}
	protoPorts(&e, strings.ToLower(m[1]), m[3], m[5])
	return e.marshal()
}

var (
	bindRE    = regexp.MustCompile(`client (?:@\S+ )?([0-9a-fA-F.:]+)#(\d+)(?: \([^)]*\))?: query: (\S+) IN (\S+)`)
	dnsmasqRE = regexp.MustCompile(`query\[(\w+)\] (\S+) from ([0-9a-fA-F.:]+)`)
	nxRE      = regexp.MustCompile(`reply (\S+) is NXDOMAIN`)
)

// adaptDNS reads a BIND query log or dnsmasq line (queries; dnsmasq
// NXDOMAIN replies too).
func adaptDNS(raw []byte, c Context) ([]byte, bool) {
	line := string(raw)
	if c.Host == "" {
		return nil, false
	}
	e := v1{Time: stamp(c.Now), Kind: "network", Action: "dns.query", Outcome: "success", Host: c.Host, Attrs: map[string]string{}}
	var name, qtype string
	if m := bindRE.FindStringSubmatch(line); m != nil {
		e.SrcIP, name, qtype = ipOf(m[1]), m[3], m[4]
		if n, err := strconv.Atoi(m[2]); err == nil {
			e.SrcPort = port(n)
		}
	} else if m := dnsmasqRE.FindStringSubmatch(line); m != nil {
		qtype, name, e.SrcIP = m[1], m[2], ipOf(m[3])
	} else if m := nxRE.FindStringSubmatch(line); m != nil {
		e.Action, e.Outcome, name = "dns.reply", "failure", m[1]
		e.Attrs["rcode"] = "nxdomain"
	} else {
		return nil, false
	}
	e.Attrs["query"] = field(strings.ToLower(strings.TrimSuffix(name, ".")))
	if qtype != "" {
		e.Attrs["qtype"] = token(qtype)
	}
	e.Message = message(e.Attrs["query"])
	e.DstPort = port(53)
	return e.marshal()
}

var ovpnRE = regexp.MustCompile(`(?:([^\s/]+)/)?\[?([0-9a-fA-F.:]+?)\]?:(\d+) (?:\[([^\]]*)\] )?(Peer Connection Initiated|TLS Auth Error|AUTH_FAILED|.*authentication failed|.*SIGTERM|.*Inactivity timeout)`)

// adaptOpenVPN reads OpenVPN server log lines about client sessions.
func adaptOpenVPN(raw []byte, c Context) ([]byte, bool) {
	m := ovpnRE.FindStringSubmatch(string(raw))
	if m == nil || c.Host == "" {
		return nil, false
	}
	user := m[1]
	if user == "" {
		user = m[4]
	}
	e := v1{Time: stamp(c.Now), Kind: "auth", Action: "vpn.login", Outcome: "success", Host: c.Host, User: field(user), SrcIP: ipOf(m[2]),
		Message: message(m[5]), Attrs: map[string]string{"vpn": "openvpn"}}
	if n, err := strconv.Atoi(m[3]); err == nil {
		e.SrcPort = port(n)
	}
	switch ev := strings.ToLower(m[5]); {
	case strings.Contains(ev, "fail") || strings.Contains(ev, "error"):
		e.Outcome = "failure"
	case strings.Contains(ev, "sigterm") || strings.Contains(ev, "timeout"):
		e.Action = "vpn.logout"
	}
	if e.SrcIP == "" {
		return nil, false
	}
	return e.marshal()
}

// adaptSquid reads Squid's native access.log.
func adaptSquid(raw []byte, c Context) ([]byte, bool) {
	f := strings.Fields(string(raw))
	if len(f) < 7 || c.Host == "" {
		return nil, false
	}
	sec, err := strconv.ParseFloat(f[0], 64)
	if err != nil {
		return nil, false
	}
	t := time.Unix(int64(sec), 0)
	code, status, _ := strings.Cut(f[3], "/")
	e := v1{Time: stamp(t), Kind: "network", Action: "proxy.request", Outcome: "success", Host: c.Host, SrcIP: ipOf(f[2]),
		Message: message(f[5] + " " + f[6]), Attrs: map[string]string{"method": token(f[5]), "url": field(f[6]), "cache": token(code), "status": field(status)}}
	if e.SrcIP == "" {
		return nil, false
	}
	if len(f) > 7 && f[7] != "-" {
		e.User = field(f[7])
	}
	if strings.Contains(code, "DENIED") || strings.HasPrefix(status, "4") || strings.HasPrefix(status, "5") {
		e.Outcome = "failure"
	}
	return e.marshal()
}
