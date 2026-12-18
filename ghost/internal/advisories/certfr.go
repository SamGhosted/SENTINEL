// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package advisories

import (
	"encoding/json"
	"errors"
	"regexp"
	"strings"
)

// ParseCERTFR reads the JSON export of a CERT-FR advisory or alert
// (https://www.cert.ssi.gouv.fr/avis/<reference>/json/). Affected systems
// are given as text ("Cisco IOS XE versions antérieures à 17.9.4"): the
// usual phrasings are read; others keep the product with every version
// (to be checked by the analyst).
func ParseCERTFR(raw []byte) (Advisory, error) {
	if len(raw) > MaxDocument {
		return Advisory{}, errors.New("advisories: CERT-FR document too large")
	}
	var d struct {
		Reference       string `json:"reference"`
		Title           string `json:"title"`
		Summary         string `json:"summary"`
		Solution        string `json:"solution"`
		AffectedSystems []struct {
			Description string `json:"description"`
			Product     struct {
				Name   string `json:"name"`
				Vendor struct {
					Name string `json:"name"`
				} `json:"vendor"`
			} `json:"product"`
		} `json:"affected_systems"`
		CVEs []struct {
			Name string `json:"name"`
		} `json:"cves"`
		Revisions []struct {
			RevisionDate string `json:"revision_date"`
		} `json:"revisions"`
		Links []struct {
			URL string `json:"url"`
		} `json:"links"`
	}
	if err := json.Unmarshal(raw, &d); err != nil || !strings.HasPrefix(d.Reference, "CERTFR-") {
		return Advisory{}, errors.New("advisories: not a CERT-FR advisory export")
	}
	a := Advisory{ID: d.Reference, Source: "cert-fr", Title: clip(d.Title, 300), URL: certfrURL(d.Reference), Fix: clip(d.Solution, 400)}
	if a.Fix == "" {
		a.Fix = "Se référer au bulletin de sécurité de l'éditeur pour l'obtention des correctifs (voir les liens de l'avis)."
	}
	for _, l := range d.Links {
		if a.FixURL == "" && strings.HasPrefix(l.URL, "https://") && !strings.Contains(l.URL, "cve.org") && !strings.Contains(l.URL, "cert.ssi.gouv.fr") {
			a.FixURL = l.URL
		}
	}
	if len(d.Revisions) > 0 {
		a.Released = d.Revisions[0].RevisionDate
	}
	var names []string
	for _, c := range d.CVEs {
		names = append(names, c.Name)
	}
	a.CVEs = cves(strings.Join(names, " "))
	for _, s := range d.AffectedSystems {
		af := Affected{Vendor: s.Product.Vendor.Name, Product: s.Product.Name}
		parseFrench(s.Description, &af)
		a.Affected = append(a.Affected, af)
	}
	return a, nil
}

func certfrURL(ref string) string {
	kind := "avis"
	if strings.Contains(ref, "-ALE-") {
		kind = "alerte"
	}
	return "https://www.cert.ssi.gouv.fr/" + kind + "/" + ref + "/"
}

var (
	frBefore  = regexp.MustCompile(`(?i)versions? ([0-9][0-9A-Za-z.()_-]*\.x )?(?:antérieures? à|inférieures? à|avant(?: la)?)(?: la (?:version )?)? ?v?([0-9][0-9A-Za-z.()_-]*)`)
	frThrough = regexp.MustCompile(`(?i)versions? (?:antérieures? ou égales? à|jusqu'à|inférieures? ou égales? à) ?v?([0-9][0-9A-Za-z.()_-]*)`)
	frFrom    = regexp.MustCompile(`(?i)versions? ([0-9][0-9A-Za-z._-]*)\.x`)
	frExact   = regexp.MustCompile(`(?i)versions? ([0-9][0-9A-Za-z._-]*)$`)
)

func parseFrench(desc string, af *Affected) {
	d := strings.TrimSpace(desc)
	switch {
	case frThrough.MatchString(d):
		af.Through = strings.TrimRight(frThrough.FindStringSubmatch(d)[1], ".")
	case frBefore.MatchString(d):
		m := frBefore.FindStringSubmatch(d)
		af.Before = strings.TrimRight(m[2], ".")
		if m[1] != "" {
			af.From = strings.TrimSuffix(strings.TrimSpace(m[1]), ".x")
		}
		af.Fixed = af.Before
	case frExact.MatchString(d):
		af.Versions = []string{frExact.FindStringSubmatch(d)[1]}
	}
	if af.From == "" && frFrom.MatchString(d) && af.Before != "" {
		af.From = frFrom.FindStringSubmatch(d)[1]
	}
}
