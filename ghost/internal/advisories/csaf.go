// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package advisories

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// MaxDocument bounds a CSAF or CERT-FR document.
const MaxDocument = 32 << 20

type csafBranch struct {
	Category string       `json:"category"`
	Name     string       `json:"name"`
	Product  *csafProduct `json:"product"`
	Branches []csafBranch `json:"branches"`
}

type csafProduct struct {
	Name      string `json:"name"`
	ProductID string `json:"product_id"`
}

type csafDoc struct {
	Document struct {
		Category  string `json:"category"`
		CSAFVer   string `json:"csaf_version"`
		Title     string `json:"title"`
		Publisher struct {
			Name string `json:"name"`
		} `json:"publisher"`
		Tracking struct {
			ID                 string `json:"id"`
			InitialReleaseDate string `json:"initial_release_date"`
			CurrentReleaseDate string `json:"current_release_date"`
		} `json:"tracking"`
		References []struct {
			Category string `json:"category"`
			URL      string `json:"url"`
		} `json:"references"`
	} `json:"document"`
	ProductTree struct {
		Branches         []csafBranch  `json:"branches"`
		FullProductNames []csafProduct `json:"full_product_names"`
	} `json:"product_tree"`
	Vulnerabilities []struct {
		CVE           string `json:"cve"`
		ProductStatus struct {
			KnownAffected []string `json:"known_affected"`
			Fixed         []string `json:"fixed"`
			FirstFixed    []string `json:"first_fixed"`
		} `json:"product_status"`
		Scores []struct {
			CVSSv3 struct {
				BaseScore float64 `json:"baseScore"`
			} `json:"cvss_v3"`
			Products []string `json:"products"`
		} `json:"scores"`
		Remediations []struct {
			Category   string   `json:"category"`
			Details    string   `json:"details"`
			URL        string   `json:"url"`
			ProductIDs []string `json:"product_ids"`
		} `json:"remediations"`
	} `json:"vulnerabilities"`
}

// product as placed in the tree: vendor, name, version (or range).
type placed struct {
	vendor, name, version, rng string
}

func walk(bs []csafBranch, cur placed, out map[string]placed) {
	for _, b := range bs {
		p := cur
		switch b.Category {
		case "vendor":
			p.vendor = b.Name
		case "product_name", "product_family":
			if p.name == "" || b.Category == "product_name" {
				p.name = b.Name
			}
		case "product_version":
			p.version = b.Name
		case "product_version_range":
			p.rng = b.Name
		}
		if b.Product != nil && b.Product.ProductID != "" {
			out[b.Product.ProductID] = p
		}
		walk(b.Branches, p, out)
	}
}

// ParseCSAF reads a CSAF 2.0 document into advisories (one per document,
// with the affected products of all its vulnerabilities).
func ParseCSAF(raw []byte) (Advisory, error) {
	if len(raw) > MaxDocument {
		return Advisory{}, errors.New("advisories: CSAF document too large")
	}
	var d csafDoc
	if err := json.Unmarshal(raw, &d); err != nil {
		return Advisory{}, fmt.Errorf("advisories: not a CSAF document: %w", err)
	}
	if !strings.HasPrefix(d.Document.CSAFVer, "2.") || d.Document.Tracking.ID == "" {
		return Advisory{}, errors.New("advisories: CSAF 2.0 document expected")
	}
	prods := map[string]placed{}
	walk(d.ProductTree.Branches, placed{}, prods)
	for _, f := range d.ProductTree.FullProductNames {
		if _, ok := prods[f.ProductID]; !ok {
			prods[f.ProductID] = placed{vendor: d.Document.Publisher.Name, name: f.Name}
		}
	}
	a := Advisory{ID: d.Document.Tracking.ID, Source: "csaf:" + d.Document.Publisher.Name, Title: clip(d.Document.Title, 300),
		Released: d.Document.Tracking.CurrentReleaseDate}
	for _, r := range d.Document.References {
		if r.Category == "self" && a.URL == "" {
			a.URL = r.URL
		}
	}
	fixedOf := map[string]string{} // product name -> first fixed version
	seenAff := map[string]bool{}
	for _, v := range d.Vulnerabilities {
		if v.CVE != "" {
			a.CVEs = append(a.CVEs, v.CVE)
		}
		for _, s := range v.Scores {
			if s.CVSSv3.BaseScore > a.CVSS {
				a.CVSS = s.CVSSv3.BaseScore
			}
		}
		for _, id := range append(v.ProductStatus.FirstFixed, v.ProductStatus.Fixed...) {
			if p, ok := prods[id]; ok && p.version != "" {
				k := norm(p.vendor + " " + p.name)
				if old, ok := fixedOf[k]; !ok || CompareVersions(p.version, old) < 0 {
					fixedOf[k] = p.version
				}
			}
		}
		for _, id := range v.ProductStatus.KnownAffected {
			p, ok := prods[id]
			if !ok || seenAff[id] {
				continue
			}
			seenAff[id] = true
			af := Affected{Vendor: p.vendor, Product: p.name}
			switch {
			case p.rng != "":
				af.From, af.Before, af.Through = parseVers(p.rng)
			case p.version != "":
				af.Versions = []string{p.version}
			}
			a.Affected = append(a.Affected, af)
		}
		for _, r := range v.Remediations {
			if r.Category == "vendor_fix" && a.Fix == "" {
				a.Fix, a.FixURL = clip(r.Details, 400), r.URL
			}
		}
	}
	for i, af := range a.Affected {
		a.Affected[i].Fixed = fixedOf[norm(af.Vendor+" "+af.Product)]
	}
	a.CVEs = cves(strings.Join(a.CVEs, " "))
	return a, nil
}

// parseVers reads a "vers:" range (CSAF product_version_range), e.g.
// "vers:generic/>=17.3|<17.9.4", or a plain "<17.9.4".
func parseVers(s string) (from, before, through string) {
	if i := strings.IndexByte(s, '/'); strings.HasPrefix(s, "vers:") && i >= 0 {
		s = s[i+1:]
	}
	for _, c := range strings.Split(s, "|") {
		c = strings.TrimSpace(c)
		switch {
		case strings.HasPrefix(c, ">="):
			from = c[2:]
		case strings.HasPrefix(c, "<="):
			through = c[2:]
		case strings.HasPrefix(c, "<"):
			before = c[1:]
		case strings.HasPrefix(c, ">"):
			from = c[1:] // approximation: exclusive lower bound read as inclusive
		}
	}
	return
}

// ProviderMetadata is what the out-of-band downloader needs from a CSAF
// provider-metadata.json: where the documents are.
type ProviderMetadata struct {
	Publisher   string   `json:"publisher"`
	Directories []string `json:"directories"`
	Feeds       []string `json:"feeds"`
}

// ParseProviderMetadata reads a provider-metadata.json.
func ParseProviderMetadata(raw []byte) (ProviderMetadata, error) {
	var m struct {
		Publisher struct {
			Name string `json:"name"`
		} `json:"publisher"`
		Distributions []struct {
			DirectoryURL string `json:"directory_url"`
			Rolie        struct {
				Feeds []struct {
					URL string `json:"url"`
				} `json:"feeds"`
			} `json:"rolie"`
		} `json:"distributions"`
	}
	if err := json.Unmarshal(raw, &m); err != nil || m.Publisher.Name == "" {
		return ProviderMetadata{}, errors.New("advisories: not a CSAF provider-metadata.json")
	}
	p := ProviderMetadata{Publisher: m.Publisher.Name}
	for _, d := range m.Distributions {
		if strings.HasPrefix(d.DirectoryURL, "https://") {
			p.Directories = append(p.Directories, d.DirectoryURL)
		}
		for _, f := range d.Rolie.Feeds {
			if strings.HasPrefix(f.URL, "https://") {
				p.Feeds = append(p.Feeds, f.URL)
			}
		}
	}
	return p, nil
}
