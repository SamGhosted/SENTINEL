// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package forensics

import (
	"bytes"
	"fmt"
	"net"
	"sort"
	"strings"
	"time"
)

// Indicators of compromise to look for (from the intelligence feeds, the
// case, or the analyst).
type Indicators struct {
	IPs     []string `json:"ips"`
	Domains []string `json:"domains"`
	SHA256  []string `json:"sha256"`  // of a whole artefact or of an extracted file
	Strings []string `json:"strings"` // names, paths, command fragments
}

// Scanner matches content rules (YARA rules of E8 when present).
type Scanner interface {
	Scan(name string, data []byte) []string
}

// Hit is an indicator found in an artefact.
type Hit struct {
	Item      string `json:"item"`
	Artefact  string `json:"artefact"`
	Indicator string `json:"indicator"`
	Type      string `json:"type"`
	Line      int    `json:"line,omitempty"`
	Excerpt   string `json:"excerpt,omitempty"`
}

// SearchIndicators looks for the indicators in the artefacts' content.
func SearchIndicators(items []Item, content map[string][]byte, ind Indicators, sc Scanner) []Hit {
	var out []Hit
	needles := map[string]string{}
	for _, v := range ind.IPs {
		needles[v] = "ip"
	}
	for _, v := range ind.Domains {
		needles[strings.ToLower(v)] = "domaine"
	}
	for _, v := range ind.Strings {
		needles[v] = "chaîne"
	}
	hashes := map[string]bool{}
	for _, h := range ind.SHA256 {
		hashes[strings.ToLower(h)] = true
	}
	keys := make([]string, 0, len(needles))
	for k := range needles {
		if k != "" {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	for _, it := range items {
		data, ok := content[it.ID]
		if !ok {
			continue
		}
		if hashes[it.SHA256] {
			out = append(out, Hit{Item: it.ID, Artefact: it.Name, Indicator: it.SHA256, Type: "empreinte"})
		}
		for i, ln := range bytes.Split(data, []byte("\n")) {
			low := bytes.ToLower(ln)
			for _, k := range keys {
				t := needles[k]
				var found bool
				if t == "ip" {
					found = containsIP(ln, k)
				} else if t == "domaine" {
					found = bytes.Contains(low, []byte(k))
				} else {
					found = bytes.Contains(ln, []byte(k))
				}
				if found {
					out = append(out, Hit{Item: it.ID, Artefact: it.Name, Indicator: k, Type: t, Line: i + 1, Excerpt: clip(strings.TrimSpace(string(ln)), 200)})
				}
			}
		}
		if sc != nil {
			for _, r := range sc.Scan(it.Name, data) {
				out = append(out, Hit{Item: it.ID, Artefact: it.Name, Indicator: r, Type: "règle"})
			}
		}
	}
	return out
}

// containsIP matches an address as a whole token (10.0.0.1 not in 10.0.0.10).
func containsIP(line []byte, ip string) bool {
	for i := 0; ; {
		j := bytes.Index(line[i:], []byte(ip))
		if j < 0 {
			return false
		}
		j += i
		before := j == 0 || !isAddrChar(line[j-1])
		after := j+len(ip) >= len(line) || !isAddrChar(line[j+len(ip)])
		if before && after {
			return true
		}
		i = j + 1
	}
}

func isAddrChar(c byte) bool {
	return c == '.' || c == ':' || c >= '0' && c <= '9' || c >= 'a' && c <= 'f'
}

// StringRule is a simple content rule (name and strings), used when the
// YARA engine (E8) is not available: every string must be present.
type StringRule struct {
	Name    string
	Strings []string
}

// StringScanner applies string rules.
type StringScanner []StringRule

func (s StringScanner) Scan(_ string, data []byte) []string {
	var out []string
	for _, r := range s {
		all := len(r.Strings) > 0
		for _, x := range r.Strings {
			all = all && bytes.Contains(data, []byte(x))
		}
		if all {
			out = append(out, r.Name)
		}
	}
	return out
}

// Flow is an outbound network flow (from the flow records, E4).
type Flow struct {
	Time  time.Time `json:"time"`
	Src   string    `json:"src"`
	Dst   string    `json:"dst"`
	Port  int       `json:"port"`
	Bytes int64     `json:"bytes"`
}

// Exfil is a sign of data leaving.
type Exfil struct {
	At       time.Time `json:"at"`
	Kind     string    `json:"kind"` // archive-then-send, transfer-tool, volume, new-destination
	Summary  string    `json:"summary"`
	Evidence []string  `json:"evidence"` // event or flow references
}

// ExfilOptions tune the exfiltration search.
type ExfilOptions struct {
	Window time.Duration // archive then send within this window (default 2 h)
	Volume int64         // outbound bytes to one destination above which to report (default 100 MB)
	Known  []string      // usual destinations (addresses or networks)
}

// DetectExfiltration looks at the timeline and the flows.
func DetectExfiltration(tl []Event, flows []Flow, o ExfilOptions) []Exfil {
	if o.Window == 0 {
		o.Window = 2 * time.Hour
	}
	if o.Volume == 0 {
		o.Volume = 100 << 20
	}
	var out []Exfil
	var lastArchive *Event
	for i := range tl {
		e := tl[i]
		switch e.Kind {
		case EvArchive:
			lastArchive = &tl[i]
		case EvTransfer:
			x := Exfil{At: e.Time, Kind: "transfer-tool", Summary: "outil de transfert utilisé : " + e.Summary, Evidence: []string{e.Item + " " + e.Source}}
			if lastArchive != nil && lastArchive.Host == e.Host && !e.Time.Before(lastArchive.Time) && e.Time.Sub(lastArchive.Time) <= o.Window {
				x.Kind = "archive-then-send"
				x.Summary = fmt.Sprintf("archivage puis envoi en %s : %s, puis %s", e.Time.Sub(lastArchive.Time).Round(time.Second), lastArchive.Summary, e.Summary)
				x.Evidence = append([]string{lastArchive.Item + " " + lastArchive.Source}, x.Evidence...)
			}
			out = append(out, x)
		}
	}
	var known []*net.IPNet
	for _, k := range o.Known {
		if !strings.Contains(k, "/") {
			if strings.Contains(k, ":") {
				k += "/128"
			} else {
				k += "/32"
			}
		}
		if _, n, err := net.ParseCIDR(k); err == nil {
			known = append(known, n)
		}
	}
	isKnown := func(a string) bool {
		ip := net.ParseIP(a)
		if ip == nil {
			return false
		}
		if ip.IsPrivate() || ip.IsLoopback() {
			return true
		}
		for _, n := range known {
			if n.Contains(ip) {
				return true
			}
		}
		return false
	}
	type agg struct {
		bytes       int64
		first, last time.Time
		n           int
	}
	per := map[string]*agg{}
	for _, f := range flows {
		k := f.Src + " → " + f.Dst
		a := per[k]
		if a == nil {
			a = &agg{first: f.Time}
			per[k] = a
		}
		a.bytes += f.Bytes
		a.n++
		if f.Time.After(a.last) {
			a.last = f.Time
		}
		if f.Time.Before(a.first) {
			a.first = f.Time
		}
	}
	keys := make([]string, 0, len(per))
	for k := range per {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		a := per[k]
		dst := k[strings.Index(k, "→ ")+len("→ "):]
		if isKnown(dst) {
			continue
		}
		if a.bytes >= o.Volume {
			out = append(out, Exfil{At: a.first, Kind: "volume", Summary: fmt.Sprintf("%s : %d Mo envoyés en %d flux entre %s et %s", k, a.bytes>>20, a.n, a.first.Format(time.RFC3339), a.last.Format(time.RFC3339)),
				Evidence: []string{"flows " + k}})
		} else if len(o.Known) > 0 {
			out = append(out, Exfil{At: a.first, Kind: "new-destination", Summary: fmt.Sprintf("destination inhabituelle %s (%d octets)", k, a.bytes), Evidence: []string{"flows " + k}})
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].At.Before(out[j].At) })
	return out
}
