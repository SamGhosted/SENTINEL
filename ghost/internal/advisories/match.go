// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package advisories

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/finding"
	"github.com/SamGhosted/SENTINEL/ghost/internal/vulnprio"
)

// ReportFormat names the match report.
const ReportFormat = "ghost.advisories.v1"

// Engine and technique of the findings.
const (
	Engine    = "advisories"
	Technique = "advisory-correlation"
)

// Hit is an advisory that applies to a device.
type Hit struct {
	Device      Device   `json:"device"`
	Advisory    string   `json:"advisory"`
	Source      string   `json:"source"`
	Title       string   `json:"title"`
	URL         string   `json:"url,omitempty"`
	CVEs        []string `json:"cves"`
	CVSS        float64  `json:"cvss,omitempty"`
	KEV         []string `json:"kev,omitempty"` // CVEs exploited in the wild
	Ransomware  bool     `json:"ransomware,omitempty"`
	Fixed       string   `json:"fixed,omitempty"`
	Remediation string   `json:"remediation"`
}

// Life is the support state of a device or product.
type Life struct {
	Device      Device     `json:"device"`
	Status      LifeStatus `json:"status"`
	Remediation string     `json:"remediation"`
}

// Report of the matching.
type Report struct {
	Format     string `json:"format"`
	At         string `json:"at"`
	Devices    int    `json:"devices"`
	Advisories int    `json:"advisories"`
	Hits       []Hit  `json:"hits"`
	Life       []Life `json:"lifecycle"`
}

var stop = map[string]bool{"software": true, "firmware": true, "os": true, "operating": true, "system": true, "series": true, "and": true, "for": true, "the": true}

func words(s string) []string {
	var out []string
	for _, w := range strings.Fields(norm(s)) {
		if !stop[w] {
			out = append(out, w)
		}
	}
	return out
}

// sameProduct: the vendor names agree and every significant word of the
// shorter product name appears in the other ("IOS XE" and "Cisco IOS XE
// Software").
func sameProduct(d Device, a Affected) bool {
	dv, av := norm(d.Vendor), norm(a.Vendor)
	if dv != "" && av != "" && !strings.Contains(dv, av) && !strings.Contains(av, dv) {
		return false
	}
	dw, aw := words(d.Product), words(a.Product)
	if len(dw) == 0 || len(aw) == 0 {
		return false
	}
	short, long := dw, aw
	if len(aw) < len(dw) {
		short, long = aw, dw
	}
	set := map[string]bool{}
	for _, w := range long {
		set[w] = true
	}
	if av != "" {
		set[av] = true
		for _, w := range strings.Fields(av) {
			set[w] = true
		}
	}
	for _, w := range short {
		if !set[w] {
			return false
		}
	}
	// "IOS" must not match "IOS XE": the longer name may only add the vendor.
	extra := 0
	for _, w := range long {
		found := false
		for _, s := range short {
			found = found || s == w
		}
		if !found && !strings.Contains(av+" "+dv, w) {
			extra++
		}
	}
	return extra == 0
}

// Match matches the devices against the advisories and the KEV catalogue,
// and the lifecycles.
func Match(devs []Device, advs []Advisory, kev *vulnprio.KEV, life Lifecycles, now time.Time) Report {
	r := Report{Format: ReportFormat, At: now.UTC().Format(time.RFC3339), Devices: len(devs), Advisories: len(advs), Hits: []Hit{}, Life: []Life{}}
	for _, d := range devs {
		for _, a := range advs {
			for _, af := range a.Affected {
				if !sameProduct(d, af) || !af.Covers(d.Version) {
					continue
				}
				h := Hit{Device: d, Advisory: a.ID, Source: a.Source, Title: a.Title, URL: a.URL, CVEs: a.CVEs, CVSS: a.CVSS, Fixed: af.Fixed}
				if kev != nil {
					for _, c := range a.CVEs {
						if e, ok := kev.Entries[c]; ok {
							h.KEV = append(h.KEV, c)
							h.Ransomware = h.Ransomware || e.Ransomware
						}
					}
				}
				link := a.URL
				if a.FixURL != "" {
					link = a.FixURL
				}
				switch {
				case af.Fixed != "":
					h.Remediation = fmt.Sprintf("Mettre à jour %s %s de la version %s vers la version %s ou plus récente (avis %s : %s).", d.Vendor, d.Product, d.Version, af.Fixed, a.ID, link)
				case a.Fix != "":
					h.Remediation = fmt.Sprintf("%s (avis %s : %s)", a.Fix, a.ID, link)
				default:
					h.Remediation = fmt.Sprintf("Appliquer le correctif ou la contournement de l'avis %s : %s", a.ID, link)
				}
				r.Hits = append(r.Hits, h)
				break
			}
		}
		if life != nil {
			key := lifeKey(d)
			if key != "" {
				st := life.Status(key, d.Version, now, 180*24*time.Hour)
				if st.State == EndOfLife || st.State == EndingSoon {
					rem := fmt.Sprintf("Migrer %s %s (fin de support le %s) vers une version supportée", d.Product, d.Version, st.EOL)
					if st.Target != "" {
						rem += " : " + st.Target + " ou plus récente"
					}
					if st.State == EndingSoon {
						rem = "Planifier avant le " + st.EOL + " : " + strings.ToLower(rem[:1]) + rem[1:]
					}
					r.Life = append(r.Life, Life{Device: d, Status: st, Remediation: rem + "."})
				}
			}
		}
	}
	sort.SliceStable(r.Hits, func(i, j int) bool {
		if (len(r.Hits[i].KEV) > 0) != (len(r.Hits[j].KEV) > 0) {
			return len(r.Hits[i].KEV) > 0
		}
		return r.Hits[i].CVSS > r.Hits[j].CVSS
	})
	return r
}

// lifeKey maps a device to a lifecycle product.
func lifeKey(d Device) string {
	p := norm(d.Vendor + " " + d.Product)
	switch {
	case strings.Contains(p, "windows server"):
		return "windows-server"
	case strings.Contains(p, "windows"):
		return "windows"
	case strings.Contains(p, "ubuntu"):
		return "ubuntu"
	case strings.Contains(p, "debian"):
		return "debian"
	case strings.Contains(p, "red hat") || strings.Contains(p, "rhel"):
		return "rhel"
	case strings.Contains(p, "centos"):
		return "centos"
	}
	w := words(d.Product)
	if len(w) == 1 {
		return w[0]
	}
	return strings.Join(w, "-")
}

// Findings turns the report into common findings with precise remediation.
func Findings(r Report, reportSHA string) ([]finding.Finding, error) {
	var out []finding.Finding
	for i, h := range r.Hits {
		sev := finding.Medium
		switch {
		case len(h.KEV) > 0 || h.CVSS >= 7:
			sev = finding.High
		case h.CVSS > 0 && h.CVSS < 4:
			sev = finding.Low
		}
		title := fmt.Sprintf("%s %s %s concerné par l'avis %s", h.Device.Vendor, h.Device.Product, h.Device.Version, h.Advisory)
		if h.Fixed != "" {
			title += " : passer en " + h.Fixed
		}
		if len(h.KEV) > 0 {
			title += " (exploité activement)"
		}
		rl := "ADVISORY-VENDOR"
		if len(h.KEV) > 0 {
			rl = "ADVISORY-KEV"
		}
		ex, _ := json.Marshal(h)
		f, err := finding.New(finding.Draft{Engine: Engine, Technique: Technique, Target: target(h.Device), Rule: rl, Title: clip(title, 190),
			Key: h.Advisory + "|" + h.Device.Product + "@" + h.Device.Version, Severity: sev, Confidence: finding.Probable,
			EvidenceOf: finding.Evidence{Ref: finding.Ref(reportSHA, fmt.Sprintf("/hits/%d", i)), SHA256: finding.Digest(string(ex))}, ObservedAt: r.At})
		if err != nil {
			return nil, err
		}
		out = append(out, f)
	}
	for i, l := range r.Life {
		sev := finding.Medium
		if l.Status.State == EndingSoon {
			sev = finding.Low
		}
		ex, _ := json.Marshal(l)
		title := fmt.Sprintf("%s %s : %s (fin le %s)", l.Device.Product, l.Device.Version, l.Status.State, l.Status.EOL)
		if l.Status.Target != "" {
			title += ", cible " + l.Status.Target
		}
		f, err := finding.New(finding.Draft{Engine: Engine, Technique: Technique, Target: target(l.Device), Rule: "ADVISORY-END-OF-LIFE", Title: clip(title, 190),
			Key: l.Device.Product + "@" + l.Device.Version, Severity: sev, Confidence: finding.Confirmed,
			EvidenceOf: finding.Evidence{Ref: finding.Ref(reportSHA, fmt.Sprintf("/lifecycle/%d", i)), SHA256: finding.Digest(string(ex))}, ObservedAt: r.At})
		if err != nil {
			return nil, err
		}
		out = append(out, f)
	}
	finding.Sort(out)
	return out, nil
}

func target(d Device) string {
	h := strings.Map(func(r rune) rune {
		if r <= ' ' || r > '~' || strings.ContainsRune("<>\"'`", r) {
			return '_'
		}
		return r
	}, d.Host)
	if h == "" {
		h = "unknown"
	}
	return "host:" + clip(h, 200)
}

func rule(s string) string {
	var b strings.Builder
	for _, c := range s {
		if c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '.' || c == '_' {
			b.WriteRune(c)
		} else {
			b.WriteByte('-')
		}
	}
	x := b.String()
	if len(x) > 60 {
		x = x[:60]
	}
	return x
}
