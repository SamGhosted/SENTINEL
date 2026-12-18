// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

// Command ghost-pkgvuln is GHOST's authenticated vulnerability assessment
// (docs/ghost/ANALYSE-AUTHENTIFIEE.md).
//
//	ghost-pkgvuln update -ecosystem "Debian:12" -out DIR      download OSV and build the release index (network, out of band)
//	ghost-pkgvuln index  -ecosystem "Debian:12" -zip all.zip -out DIR   same, from an archive copied by hand (air-gapped sites)
//	ghost-pkgvuln assess -in EXPORT.json[,..] -db DIR [-kev KEV.json] [-epss EPSS.csv.gz]
//	                     [-format text|json|findings] [-out FILE]
//
// "assess" is offline: it reads collector exports (data.packages) and the
// release indexes in DIR (osv-<ecosystem>.idx.gz).
package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/finding"
	"github.com/SamGhosted/SENTINEL/ghost/internal/pkgvuln"
	"github.com/SamGhosted/SENTINEL/ghost/internal/vulnprio"
)

// MaxArchive bounds a downloaded archive.
const MaxArchive = 4 << 30

func main() { os.Exit(run(context.Background(), os.Args[1:], os.Stdout, os.Stderr)) }

func indexName(eco string) string {
	r := strings.NewReplacer(":", "_", " ", "_", "/", "_")
	return "osv-" + r.Replace(eco) + ".idx.gz"
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "usage: ghost-pkgvuln update|assess ...")
		return 2
	}
	fail := func(err error) int { fmt.Fprintln(stderr, "error:", err); return 1 }
	switch args[0] {
	case "update":
		fs := flag.NewFlagSet("update", flag.ContinueOnError)
		fs.SetOutput(stderr)
		eco := fs.String("ecosystem", "", `OSV ecosystem as exported by the collector, e.g. "Debian:12"`)
		out := fs.String("out", "", "database directory")
		if fs.Parse(args[1:]) != nil || *eco == "" || *out == "" || pkgvuln.KindOf(*eco) == 0 {
			fs.Usage()
			return 2
		}
		if err := update(ctx, *eco, *out, stderr); err != nil {
			return fail(err)
		}
		// Exploitation catalogues next to the index (lab correction C6): a
		// failure keeps the previous files and is said, never fatal.
		for _, c := range intelFeeds {
			if err := fetchIntel(ctx, c, *out); err != nil {
				fmt.Fprintf(stderr, "%s non mis à jour (fichier précédent conservé) : %v\n", c.name, err)
			} else {
				fmt.Fprintf(stderr, "%s à jour : %s\n", c.name, filepath.Join(*out, c.file))
			}
		}
		return 0
	case "index":
		fs := flag.NewFlagSet("index", flag.ContinueOnError)
		fs.SetOutput(stderr)
		eco := fs.String("ecosystem", "", "OSV ecosystem release")
		zipPath := fs.String("zip", "", "OSV archive (all.zip)")
		out := fs.String("out", "", "database directory")
		if fs.Parse(args[1:]) != nil || *eco == "" || *zipPath == "" || *out == "" || pkgvuln.KindOf(*eco) == 0 {
			fs.Usage()
			return 2
		}
		if err := buildIndex(*eco, *zipPath, *out, stderr); err != nil {
			return fail(err)
		}
		return 0
	case "assess":
		return assess(args[1:], stdout, stderr)
	}
	fmt.Fprintln(stderr, "usage: ghost-pkgvuln update|assess ...")
	return 2
}

// intelFeed is an exploitation catalogue downloaded next to the indexes.
type intelFeed struct {
	name, url, file string
	check           func([]byte) error
}

// intelFeeds: CISA's catalogue of vulnerabilities exploited in the wild, and
// FIRST's EPSS scores (probability of exploitation within 30 days).
var intelFeeds = []intelFeed{
	{"catalogue CISA KEV", "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json", pkgvuln.KEVFile,
		func(b []byte) error { _, err := vulnprio.ParseKEV(b); return err }},
	{"scores EPSS", "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz", pkgvuln.EPSSFile,
		func(b []byte) error { _, err := vulnprio.ParseEPSS(b); return err }},
}

// fetchIntel downloads one catalogue, checks that it parses, and replaces
// the previous file atomically.
func fetchIntel(ctx context.Context, c intelFeed, dir string) error {
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, c.url, nil)
	resp, err := (&http.Client{Timeout: 5 * time.Minute}).Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s: HTTP %d", c.url, resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 256<<20))
	if err != nil {
		return err
	}
	if err := c.check(raw); err != nil {
		return fmt.Errorf("contenu invalide : %w", err)
	}
	if err := os.MkdirAll(dir, 0o755); err != nil { // #nosec G301 -- public vulnerability database, readable by the services that use it
		return err
	}
	tmp := filepath.Join(dir, "."+c.file+".tmp")
	if err := os.WriteFile(tmp, raw, 0o644); err != nil { // #nosec G306 -- public catalogue
		return err
	}
	return os.Rename(tmp, filepath.Join(dir, c.file))
}

// update downloads the OSV archive of an ecosystem. The OSV bucket publishes
// one archive per ecosystem; a distribution release is a sub-ecosystem of it
// ("Debian:12" lives in "Debian"), so the base archive is fetched and the
// release is selected when reading.
func update(ctx context.Context, eco, dir string, stderr io.Writer) error {
	base, _, _ := strings.Cut(eco, ":")
	u := "https://osv-vulnerabilities.storage.googleapis.com/" + url.PathEscape(base) + "/all.zip"
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	resp, err := (&http.Client{Timeout: 30 * time.Minute}).Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s: HTTP %d", u, resp.StatusCode)
	}
	if err := os.MkdirAll(dir, 0o755); err != nil { // #nosec G301 -- public vulnerability database, readable by the services that use it
		return err
	}
	tmp := filepath.Join(dir, "."+base+".download.zip")
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600) // #nosec G304 -- file named by the operator on the command line or in the configuration
	if err != nil {
		return err
	}
	defer os.Remove(tmp)
	n, err := io.Copy(f, io.LimitReader(resp.Body, MaxArchive+1))
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil && n > MaxArchive {
		err = errors.New("archive too large")
	}
	if err != nil {
		return fmt.Errorf("download failed, previous index kept: %w", err)
	}
	if err := buildIndex(eco, tmp, dir, stderr); err != nil {
		return err
	}
	// Ubuntu publishes the fixes of a release out of standard support in a
	// separate ecosystem, "Ubuntu:Pro:<release>" (ESM): without it every such
	// fix reads as "no fix" (lab correction C28). Built from the same archive.
	if pro := pkgvuln.ProEcosystem(eco); pro != "" {
		if err := buildIndex(pro, tmp, dir, stderr); err != nil {
			fmt.Fprintf(stderr, "index %s non construit : %v\n", pro, err)
		}
	}
	return nil
}

// buildIndex extracts one release from an OSV archive into a compact index,
// written atomically: a failure keeps the previous index.
func buildIndex(eco, zipPath, dir string, stderr io.Writer) error {
	zf, err := os.Open(zipPath) // #nosec G304 -- file named by the operator on the command line or in the configuration
	if err != nil {
		return err
	}
	defer zf.Close()
	st, err := zf.Stat()
	if err != nil {
		return err
	}
	h := sha256.New()
	if _, err := io.Copy(h, zf); err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o755); err != nil { // #nosec G301 -- public vulnerability database, readable by the services that use it
		return err
	}
	body, err := os.CreateTemp(dir, ".body-*")
	if err != nil {
		return err
	}
	defer os.Remove(body.Name())
	defer body.Close()
	iw := pkgvuln.NewIndexWriter(body)
	pkgs := map[string]bool{}
	records, skipped, err := pkgvuln.ScanZip(zf, st.Size(), eco, nil, func(a pkgvuln.Advisory) error {
		pkgs[a.Package] = true
		return iw.Add(a)
	})
	if err != nil {
		return fmt.Errorf("archive refused, previous index kept: %w", err)
	}
	n := iw.Entries
	if n == 0 {
		return fmt.Errorf("no advisory for %q in this archive (check the ecosystem name), previous index kept", eco)
	}
	final := filepath.Join(dir, indexName(eco))
	out, err := os.CreateTemp(dir, ".index-*")
	if err != nil {
		return err
	}
	defer os.Remove(out.Name())
	sum := hex.EncodeToString(h.Sum(nil))
	// The body is finished by Finish (gzip trailer) before being copied.
	if err := iw.Finish(out, nil, eco, records, skipped, sum, time.Now().UTC().Format(time.RFC3339)); err != nil {
		_ = out.Close()
		return err
	}
	if _, err := body.Seek(0, io.SeekStart); err != nil {
		_ = out.Close()
		return err
	}
	if _, err := io.Copy(out, body); err != nil {
		_ = out.Close()
		return err
	}
	if err := out.Close(); err != nil {
		return err
	}
	if err := os.Chmod(out.Name(), 0o644); err != nil { // #nosec G302 -- public vulnerability database, readable by the services that use it
		return err
	}
	if err := os.Rename(out.Name(), final); err != nil {
		return err
	}
	fmt.Fprintf(stderr, "%s : %d avis sur %d paquets (%d fiches lues, %d illisibles), archive sha256 %s -> %s\n",
		eco, n, len(pkgs), records, skipped, sum, final)
	return nil
}

type export struct {
	Format      string `json:"format"`
	Host        string `json:"host"`
	CollectedAt string `json:"collected_at"`
	Data        struct {
		Packages *pkgvuln.Inventory `json:"packages"`
	} `json:"data"`
}

func assess(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("assess", flag.ContinueOnError)
	fs.SetOutput(stderr)
	in := fs.String("in", "", "collector exports, comma-separated")
	dbDir := fs.String("db", "", "database directory (ghost-pkgvuln update)")
	kevPath := fs.String("kev", "", "CISA KEV catalogue (JSON), optional")
	epssPath := fs.String("epss", "", "FIRST EPSS scores (CSV or CSV.gz), optional")
	format := fs.String("format", "text", "text, json or findings")
	out := fs.String("out", "", "write to this `file`")
	if fs.Parse(args) != nil || *in == "" || *dbDir == "" {
		fs.Usage()
		return 2
	}
	fail := func(err error) int { fmt.Fprintln(stderr, "error:", err); return 1 }
	var kev *vulnprio.KEV
	if *kevPath != "" {
		raw, err := os.ReadFile(*kevPath)
		if err != nil {
			return fail(err)
		}
		k, err := vulnprio.ParseKEV(raw)
		if err != nil {
			return fail(err)
		}
		kev = &k
	}
	var epss *vulnprio.EPSS
	if *epssPath != "" {
		raw, err := os.ReadFile(*epssPath)
		if err != nil {
			return fail(err)
		}
		e, err := vulnprio.ParseEPSS(raw)
		if err != nil {
			return fail(err)
		}
		epss = &e
	}
	var reports []pkgvuln.Report
	var all []finding.Finding
	var targets, shas []string
	for _, p := range strings.Split(*in, ",") {
		p = strings.TrimSpace(p)
		raw, err := os.ReadFile(p) // #nosec G304 -- file named by the operator on the command line or in the configuration
		if err != nil {
			return fail(err)
		}
		var e export
		if err := json.Unmarshal(raw, &e); err != nil || e.Format != "ghost.confcollect.v1" || e.Data.Packages == nil {
			return fail(fmt.Errorf("%s: not a collector export with a package inventory", p))
		}
		inv := *e.Data.Packages
		if err := inv.Check(); err != nil {
			return fail(fmt.Errorf("%s: %w", p, err))
		}
		f, err := os.Open(filepath.Join(*dbDir, indexName(inv.Ecosystem)))
		if err != nil {
			return fail(fmt.Errorf("no database for %s (run: ghost-pkgvuln update -ecosystem %q -out %s): %w", inv.Ecosystem, inv.Ecosystem, *dbDir, err))
		}
		db, built, err := pkgvuln.ReadIndex(f, inv.Ecosystem, inv.Names())
		_ = f.Close()
		if err != nil {
			return fail(err)
		}
		if t, err := time.Parse(time.RFC3339, built); err == nil && time.Since(t) > 7*24*time.Hour {
			fmt.Fprintf(stderr, "attention : base %s du %s, plus vieille qu'une semaine : lancer ghost-pkgvuln update\n", inv.Ecosystem, built[:10])
		}
		rep, err := pkgvuln.Assess(e.Host, inv, db, kev, epss)
		if err != nil {
			return fail(err)
		}
		reports = append(reports, rep)
		sum := sha256.Sum256(raw)
		at := e.CollectedAt
		if _, err := time.Parse(time.RFC3339, at); err != nil {
			at = time.Now().UTC().Format(time.RFC3339)
		}
		fsx, err := pkgvuln.Findings(rep, hex.EncodeToString(sum[:]), at)
		if err != nil {
			return fail(err)
		}
		all = append(all, fsx...)
		targets = append(targets, "host:"+strings.ReplaceAll(e.Host, " ", "_"))
		shas = append(shas, hex.EncodeToString(sum[:]))
	}
	var doc string
	switch *format {
	case "json":
		b, _ := json.MarshalIndent(reports, "", "  ")
		doc = string(b) + "\n"
	case "findings":
		sort.Strings(targets)
		sort.Strings(shas)
		basis := sha256.Sum256([]byte("pkgvuln\x00" + strings.Join(shas, "\x00")))
		set, err := finding.NewSet(finding.Source{Engine: "pkgvuln", Technique: "authenticated-package-review", Targets: targets, Basis: hex.EncodeToString(basis[:])},
			finding.Batch{Findings: all, Complete: true})
		if err != nil {
			return fail(err)
		}
		b, err := set.Marshal()
		if err != nil {
			return fail(err)
		}
		doc = string(b) + "\n"
	default:
		doc = text(reports)
	}
	if *out == "" {
		fmt.Fprint(stdout, doc)
		return 0
	}
	if err := os.WriteFile(*out, []byte(doc), 0o600); err != nil { // #nosec G703 -- file named by the operator on the command line or in the configuration
		return fail(err)
	}
	return 0
}

func text(reports []pkgvuln.Report) string {
	var b strings.Builder
	sevFR := map[string]string{"high": "ÉLEVÉE", "medium": "MOYENNE", "low": "FAIBLE", "info": "INFO"}
	for _, r := range reports {
		count := map[string]int{}
		for _, v := range r.Vulns {
			count[v.Severity]++
		}
		fmt.Fprintf(&b, "GHOST — analyse authentifiée : %s (%s), %d paquets\n", r.Host, r.Ecosystem, r.Packages)
		fmt.Fprintf(&b, "%d vulnérabilité(s) : %d élevée(s), %d moyenne(s), %d faible(s), %d info — %d corrigeable(s) maintenant, %d sans correctif publié, %d exploitée(s) dans le monde (KEV)\n",
			len(r.Vulns), count["high"], count["medium"], count["low"], count["info"], r.FixableNow, r.NoFixYet, r.KEVCount)
		// Group by package: one update fixes several weaknesses.
		type grp struct {
			pkg, inst, fix, sev string
			ids                 []string
			kev                 bool
		}
		groups := map[string]*grp{}
		var order []string
		for _, v := range r.Vulns {
			if v.Fixed == "" {
				continue
			}
			g := groups[v.Package]
			if g == nil {
				g = &grp{pkg: v.Package, inst: v.Installed, fix: v.Fixed, sev: v.Severity}
				groups[v.Package] = g
				order = append(order, v.Package)
			}
			g.ids = append(g.ids, v.ID)
			g.kev = g.kev || v.KEV
			if pkgvuln.Compare(pkgvuln.KindOf(r.Ecosystem), v.Fixed, g.fix) > 0 {
				g.fix = v.Fixed
			}
		}
		if len(order) > 0 {
			fmt.Fprintf(&b, "\nMISES À JOUR À FAIRE (%d paquet(s) source) :\n", len(order))
		}
		for i, k := range order {
			if i == 40 {
				fmt.Fprintf(&b, "  … et %d autre(s) (format json pour la liste complète)\n", len(order)-40)
				break
			}
			g := groups[k]
			ids := g.ids
			if len(ids) > 4 {
				ids = append(ids[:4:4], fmt.Sprintf("+%d", len(g.ids)-4))
			}
			mark := ""
			if g.kev {
				mark = " — EXPLOITÉE DANS LE MONDE"
			}
			fmt.Fprintf(&b, "  [%s] %s %s → %s : %s%s\n", sevFR[g.sev], g.pkg, g.inst, g.fix, strings.Join(ids, ", "), mark)
		}
		fmt.Fprintf(&b, "\nLimites : %s\n\n", strings.Join(r.Limits, " ; "))
	}
	return b.String()
}
