// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package codeaudit

import (
	"encoding/json"
	"fmt"
	"math"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/SamGhosted/SENTINEL/ghost/internal/pkgvuln"
)

// Component is one dependency declared by the code.
type Component struct {
	Ecosystem string `json:"ecosystem"` // OSV ecosystem: Go, npm, PyPI, Packagist, Maven, NuGet
	Name      string `json:"name"`
	Version   string `json:"version"`
	File      string `json:"file"` // manifest it was read from
}

// PURL is the package URL of the component (CycloneDX).
func (c Component) PURL() string {
	t := map[string]string{"Go": "golang", "npm": "npm", "PyPI": "pypi", "Packagist": "composer", "Maven": "maven", "NuGet": "nuget"}[c.Ecosystem]
	name := c.Name
	if c.Ecosystem == "Maven" {
		name = strings.Replace(name, ":", "/", 1)
	}
	return "pkg:" + t + "/" + name + "@" + c.Version
}

var (
	goReq       = rx(`^\s*(?:require\s+)?([A-Za-z0-9._~/-]+\.[A-Za-z0-9._~/-]+)\s+(v[0-9][^\s]*)`)
	pyReq       = rx(`^\s*([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?\s*==\s*([A-Za-z0-9.!+_-]+)`)
	poetryPkg   = rx(`(?m)^\[\[package\]\]\s*\nname\s*=\s*"([^"]+)"\s*\nversion\s*=\s*"([^"]+)"`)
	pomDep      = rx(`(?s)<dependency>\s*(.*?)</dependency>`)
	pomField    = func(tag string) *regexp.Regexp { return rx(`<` + tag + `>\s*([^<\s]+)\s*</` + tag + `>`) }
	pomGroup    = pomField("groupId")
	pomArtifact = pomField("artifactId")
	pomVersion  = pomField("version")
	csprojRef   = rx(`<PackageReference\s+Include="([^"]+)"\s+Version="([^"]+)"`)
)

// Dependencies reads the manifests and lock files of the tree (go.mod,
// package-lock.json, requirements*.txt, poetry.lock, Pipfile.lock,
// composer.lock, pom.xml, *.csproj). Ranges are not resolved: a lock file
// gives the exact versions.
func Dependencies(root string) ([]Component, error) {
	var out []Component
	seen := map[string]bool{}
	addc := func(c Component) {
		c.Version = strings.TrimSpace(c.Version)
		if c.Name == "" || c.Version == "" || strings.ContainsAny(c.Version, "${}*^~<> ") {
			return
		}
		k := c.Ecosystem + "\x00" + c.Name + "\x00" + c.Version
		if !seen[k] {
			seen[k] = true
			out = append(out, c)
		}
	}
	err := filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if p != root && (d.Name() == ".git" || d.Name() == "node_modules" || d.Name() == "vendor") {
				return filepath.SkipDir
			}
			return nil
		}
		name := d.Name()
		rel, _ := filepath.Rel(root, p)
		rel = filepath.ToSlash(rel)
		manifest := name == "go.mod" || name == "package-lock.json" || name == "poetry.lock" || name == "Pipfile.lock" || name == "composer.lock" ||
			name == "pom.xml" || strings.HasSuffix(name, ".csproj") || (strings.HasPrefix(name, "requirements") && strings.HasSuffix(name, ".txt"))
		if !manifest || !d.Type().IsRegular() {
			return nil
		}
		info, err := d.Info()
		if err != nil || info.Size() > 64<<20 {
			return err
		}
		b, err := os.ReadFile(p) // #nosec G304 G122 -- manifest of the tree under review, read only
		if err != nil {
			return err
		}
		switch {
		case name == "go.mod":
			for _, ln := range strings.Split(string(b), "\n") {
				if m := goReq.FindStringSubmatch(ln); m != nil && !strings.HasPrefix(strings.TrimSpace(ln), "module") {
					addc(Component{"Go", m[1], m[2], rel})
				}
			}
		case name == "package-lock.json":
			var lock struct {
				Packages     map[string]struct{ Version string } `json:"packages"`
				Dependencies map[string]struct{ Version string } `json:"dependencies"`
			}
			if json.Unmarshal(b, &lock) != nil {
				return nil
			}
			for k, v := range lock.Packages {
				if i := strings.LastIndex(k, "node_modules/"); i >= 0 {
					addc(Component{"npm", k[i+len("node_modules/"):], v.Version, rel})
				}
			}
			for k, v := range lock.Dependencies {
				addc(Component{"npm", k, v.Version, rel})
			}
		case strings.HasPrefix(name, "requirements"):
			for _, ln := range strings.Split(string(b), "\n") {
				if m := pyReq.FindStringSubmatch(ln); m != nil {
					addc(Component{"PyPI", strings.ToLower(m[1]), m[2], rel})
				}
			}
		case name == "poetry.lock":
			for _, m := range poetryPkg.FindAllStringSubmatch(string(b), -1) {
				addc(Component{"PyPI", strings.ToLower(m[1]), m[2], rel})
			}
		case name == "Pipfile.lock":
			var lock map[string]map[string]struct{ Version string }
			if json.Unmarshal(b, &lock) != nil {
				return nil
			}
			for _, sec := range []string{"default", "develop"} {
				for k, v := range lock[sec] {
					addc(Component{"PyPI", strings.ToLower(k), strings.TrimPrefix(v.Version, "=="), rel})
				}
			}
		case name == "composer.lock":
			var lock struct {
				Packages, PackagesDev []struct{ Name, Version string }
			}
			if json.Unmarshal(b, &lock) != nil {
				return nil
			}
			for _, x := range append(lock.Packages, lock.PackagesDev...) {
				addc(Component{"Packagist", x.Name, strings.TrimPrefix(x.Version, "v"), rel})
			}
		case name == "pom.xml":
			for _, m := range pomDep.FindAllStringSubmatch(string(b), -1) {
				g, a, v := pomGroup.FindStringSubmatch(m[1]), pomArtifact.FindStringSubmatch(m[1]), pomVersion.FindStringSubmatch(m[1])
				if g != nil && a != nil && v != nil {
					addc(Component{"Maven", g[1] + ":" + a[1], v[1], rel})
				}
			}
		case strings.HasSuffix(name, ".csproj"):
			for _, m := range csprojRef.FindAllStringSubmatch(string(b), -1) {
				addc(Component{"NuGet", m[1], m[2], rel})
			}
		}
		return nil
	})
	sort.Slice(out, func(i, j int) bool {
		if out[i].Ecosystem != out[j].Ecosystem {
			return out[i].Ecosystem < out[j].Ecosystem
		}
		if out[i].Name != out[j].Name {
			return out[i].Name < out[j].Name
		}
		return out[i].Version < out[j].Version
	})
	return out, err
}

// CycloneDX writes the components as a CycloneDX 1.5 JSON bill of
// materials.
func CycloneDX(target string, cs []Component, at string) ([]byte, error) {
	type comp struct {
		Type    string `json:"type"`
		Name    string `json:"name"`
		Version string `json:"version"`
		PURL    string `json:"purl"`
		BOMRef  string `json:"bom-ref"`
	}
	doc := struct {
		BOMFormat   string `json:"bomFormat"`
		SpecVersion string `json:"specVersion"`
		Version     int    `json:"version"`
		Metadata    struct {
			Timestamp string `json:"timestamp"`
			Component struct {
				Type string `json:"type"`
				Name string `json:"name"`
			} `json:"component"`
			Tools struct {
				Components []struct {
					Type string `json:"type"`
					Name string `json:"name"`
				} `json:"components"`
			} `json:"tools"`
		} `json:"metadata"`
		Components []comp `json:"components"`
	}{BOMFormat: "CycloneDX", SpecVersion: "1.5", Version: 1, Components: []comp{}}
	doc.Metadata.Timestamp = at
	doc.Metadata.Component.Type, doc.Metadata.Component.Name = "application", target
	doc.Metadata.Tools.Components = append(doc.Metadata.Tools.Components, struct {
		Type string `json:"type"`
		Name string `json:"name"`
	}{"application", "ghost codeaudit"})
	for _, c := range cs {
		doc.Components = append(doc.Components, comp{Type: "library", Name: c.Name, Version: c.Version, PURL: c.PURL(), BOMRef: c.PURL()})
	}
	return json.MarshalIndent(doc, "", "  ")
}

// compareVersions orders two versions of the language ecosystems: numeric
// parts compare as numbers, a pre-release ("-rc1", "a1") sorts before the
// release. It is an approximation of each ecosystem's own scheme, enough
// for the OSV ranges, which are written in released versions.
func compareVersions(a, b string) int {
	norm := func(s string) (parts []string, pre string) {
		s = strings.TrimPrefix(strings.TrimSpace(s), "v")
		if i := strings.IndexByte(s, '+'); i >= 0 {
			s = s[:i]
		}
		if i := strings.IndexByte(s, '-'); i >= 0 {
			s, pre = s[:i], s[i+1:]
		}
		// PyPI pre-releases: 1.0a1, 1.0rc2
		if m := rx(`^([0-9.]+)((a|b|rc|alpha|beta|dev)[0-9]*)$`).FindStringSubmatch(s); m != nil && pre == "" {
			s, pre = m[1], m[2]
		}
		return strings.Split(s, "."), pre
	}
	pa, xa := norm(a)
	pb, xb := norm(b)
	for i := 0; i < len(pa) || i < len(pb); i++ {
		x, y := "0", "0"
		if i < len(pa) {
			x = pa[i]
		}
		if i < len(pb) {
			y = pb[i]
		}
		nx, ex := strconv.Atoi(x)
		ny, ey := strconv.Atoi(y)
		switch {
		case ex == nil && ey == nil:
			if nx != ny {
				if nx < ny {
					return -1
				}
				return 1
			}
		default:
			if c := strings.Compare(x, y); c != 0 {
				return c
			}
		}
	}
	switch {
	case xa == xb:
		return 0
	case xa == "":
		return 1
	case xb == "":
		return -1
	}
	return strings.Compare(xa, xb)
}

// affected tells whether version v falls in the advisory.
func affected(a pkgvuln.Advisory, v string) bool {
	for _, x := range a.Versions {
		if compareVersions(x, v) == 0 {
			return true
		}
	}
	in := false
	for _, e := range a.Events {
		switch {
		case e.Introduced != "":
			if e.Introduced == "0" || compareVersions(v, e.Introduced) >= 0 {
				in = true
			}
		case e.Fixed != "":
			if in && compareVersions(v, e.Fixed) >= 0 {
				in = false
			}
		case e.LastAffected != "":
			if in && compareVersions(v, e.LastAffected) > 0 {
				in = false
			}
		}
	}
	return in
}

func fixedIn(a pkgvuln.Advisory, v string) string {
	for _, e := range a.Events {
		if e.Fixed != "" && compareVersions(e.Fixed, v) > 0 {
			return e.Fixed
		}
	}
	return ""
}

// DependencyIssues matches the components against OSV databases, one per
// ecosystem (from "<dir>/<Ecosystem>.zip", the OSV archives the updater
// keeps, E21). An ecosystem without a database is listed in missing.
func DependencyIssues(cs []Component, dbs map[string]pkgvuln.Database) (out []Issue, missing []string) {
	miss := map[string]bool{}
	for _, c := range cs {
		db, ok := dbs[c.Ecosystem]
		if !ok {
			miss[c.Ecosystem] = true
			continue
		}
		for _, a := range db.ByPackage[c.Name] {
			if !affected(a, c.Version) {
				continue
			}
			sev := cvssSeverity(a.CVSS)
			fix := "Pas encore de version corrigée : évaluer le retrait ou le remplacement du composant"
			if f := fixedIn(a, c.Version); f != "" {
				fix = fmt.Sprintf("Mettre à jour %s vers la version %s ou plus récente", c.Name, f)
			}
			id := a.ID
			if len(a.CVEs) > 0 {
				id += " (" + strings.Join(a.CVEs, ", ") + ")"
			}
			title := fmt.Sprintf("Composant vulnérable : %s %s — %s", c.Name, c.Version, id)
			out = append(out, Issue{ID: issueID("DEP-"+a.ID, c.File, c.Name+"@"+c.Version), Rule: "DEP-" + a.ID, Category: CatDependency, CWE: "CWE-1395",
				Severity: sev, Title: title, File: c.File, Snippet: c.PURL() + " — " + clip(a.Summary, 160), Fix: fix, Source: "osv"})
		}
	}
	for e := range miss {
		missing = append(missing, e)
	}
	sort.Strings(missing)
	return out, missing
}

// LoadOSV reads "<dir>/<Ecosystem>.zip" for the ecosystems of cs.
func LoadOSV(dir string, cs []Component) (map[string]pkgvuln.Database, error) {
	wanted := map[string]map[string]bool{}
	for _, c := range cs {
		if wanted[c.Ecosystem] == nil {
			wanted[c.Ecosystem] = map[string]bool{}
		}
		wanted[c.Ecosystem][c.Name] = true
	}
	dbs := map[string]pkgvuln.Database{}
	for eco, names := range wanted {
		p := filepath.Join(dir, path.Base(eco)+".zip")
		f, err := os.Open(p) // #nosec G304 -- operator-given OSV directory
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return nil, err
		}
		st, err := f.Stat()
		if err != nil {
			_ = f.Close()
			return nil, err
		}
		db, err := pkgvuln.ReadZip(f, st.Size(), eco, names)
		_ = f.Close()
		if err != nil {
			return nil, fmt.Errorf("%s: %w", p, err)
		}
		dbs[eco] = db
	}
	return dbs, nil
}

// cvssSeverity grades a CVSS v3 vector by its base score (FIRST CVSS 3.1
// specification); "high" when no vector is given.
func cvssSeverity(vector string) string {
	s, ok := cvss3Base(vector)
	switch {
	case !ok:
		return "high"
	case s >= 9:
		return "critical"
	case s >= 7:
		return "high"
	case s >= 4:
		return "medium"
	case s > 0:
		return "low"
	}
	return "info"
}

func cvss3Base(vector string) (float64, bool) {
	if !strings.HasPrefix(vector, "CVSS:3") {
		return 0, false
	}
	m := map[string]string{}
	for _, p := range strings.Split(vector, "/")[1:] {
		k, v, _ := strings.Cut(p, ":")
		m[k] = v
	}
	w := func(k string, t map[string]float64) (float64, bool) { x, ok := t[m[k]]; return x, ok }
	av, ok1 := w("AV", map[string]float64{"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2})
	ac, ok2 := w("AC", map[string]float64{"L": 0.77, "H": 0.44})
	ui, ok3 := w("UI", map[string]float64{"N": 0.85, "R": 0.62})
	changed := m["S"] == "C"
	prT := map[string]float64{"N": 0.85, "L": 0.62, "H": 0.27}
	if changed {
		prT = map[string]float64{"N": 0.85, "L": 0.68, "H": 0.5}
	}
	pr, ok4 := w("PR", prT)
	cia := map[string]float64{"H": 0.56, "L": 0.22, "N": 0}
	c, ok5 := w("C", cia)
	i, ok6 := w("I", cia)
	a, ok7 := w("A", cia)
	if !(ok1 && ok2 && ok3 && ok4 && ok5 && ok6 && ok7) {
		return 0, false
	}
	iss := 1 - (1-c)*(1-i)*(1-a)
	var impact float64
	if changed {
		impact = 7.52*(iss-0.029) - 3.25*math.Pow(iss-0.02, 15)
	} else {
		impact = 6.42 * iss
	}
	if impact <= 0 {
		return 0, true
	}
	expl := 8.22 * av * ac * pr * ui
	var base float64
	if changed {
		base = math.Min(1.08*(impact+expl), 10)
	} else {
		base = math.Min(impact+expl, 10)
	}
	return math.Ceil(base*10-1e-9) / 10, true
}
