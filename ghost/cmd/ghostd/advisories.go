// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/advisories"
	"github.com/SamGhosted/SENTINEL/ghost/internal/vuln"
	"github.com/SamGhosted/SENTINEL/ghost/internal/vulnprio"
)

// cmdAdvisories is the deeper audit of evolution E5
// (docs/ghost/AUDITS-PROFONDS.md): vendor CSAF and CERT-FR advisories,
// lifecycles, firmware and web technologies, offline.
//
//	ghostd advisories match -dir ADVISORIES [-devices D.json] [-snmp HOST=WALK,..] [-show HOST=FILE,..] [-kev KEV.json] [-eol DIR] [-format text|json|findings] [-out F]
//	ghostd advisories web   -in WEBCHECK.json [-dir ADVISORIES] [-cve CVEDATA.json] [-eol DIR] [-format text|json|findings] [-out F]
//	ghostd advisories sync  -provider PROVIDER-METADATA.json -dir ADVISORIES [-max N]   (network, https, out of band)
func cmdAdvisories(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "usage: ghostd advisories match|web|sync ...")
		return exitUsage
	}
	sub, args := args[0], args[1:]
	fs := newFlags("advisories "+sub, stderr)
	dir := fs.String("dir", "", "directory of CSAF and CERT-FR documents")
	devices := fs.String("devices", "", "devices file (JSON list: host, vendor, product, version)")
	snmp := fs.String("snmp", "", "SNMP walks of ENTITY-MIB: HOST=FILE,...")
	show := fs.String("show", "", "\"show version\" outputs: HOST=FILE,...")
	kevPath := fs.String("kev", "", "CISA KEV catalogue (JSON)")
	eol := fs.String("eol", "", "directory of endoflife.date product files")
	in := fs.String("in", "", "webcheck evidence (web)")
	cve := fs.String("cve", "", "CVE data set (ghost.cvedata.v1, web)")
	provider := fs.String("provider", "", "CSAF provider-metadata.json (sync)")
	max := fs.Int("max", 2000, "maximum documents to download (sync)")
	format := fs.String("format", "text", "text, json or findings")
	out := fs.String("out", "", "write to this `file`")
	if fs.Parse(args) != nil {
		return exitUsage
	}
	if sub == "sync" {
		if *provider == "" || *dir == "" {
			fs.Usage()
			return exitUsage
		}
		raw, err := os.ReadFile(*provider) // #nosec G304 -- operator-given file
		if err != nil {
			return fail(stderr, err)
		}
		meta, err := advisories.ParseProviderMetadata(raw)
		if err != nil {
			return fail(stderr, err)
		}
		ctx, cancel := context.WithTimeout(ctx, 30*time.Minute)
		defer cancel()
		n, err := advisories.SyncCSAF(ctx, advisories.HTTPFetcher{}, meta, *dir, *max)
		fmt.Fprintf(stdout, "%s : %d avis enregistrés dans %s\n", meta.Publisher, n, *dir)
		if err != nil {
			return fail(stderr, err)
		}
		return exitOK
	}
	var advs []advisories.Advisory
	if *dir != "" {
		a, skipped, err := advisories.LoadDir(*dir)
		if err != nil {
			return fail(stderr, err)
		}
		for _, s := range skipped {
			fmt.Fprintln(stderr, "ignoré (ni CSAF 2.0 ni CERT-FR) :", s)
		}
		advs = a
	}
	var kev *vulnprio.KEV
	if *kevPath != "" {
		raw, err := os.ReadFile(*kevPath) // #nosec G304 -- operator-given file
		if err != nil {
			return fail(stderr, err)
		}
		k, err := vulnprio.ParseKEV(raw)
		if err != nil {
			return fail(stderr, err)
		}
		kev = &k
	}
	life, err := advisories.LoadLifecycles(*eol)
	if err != nil {
		return fail(stderr, err)
	}
	var devs []advisories.Device
	var comps []vuln.Component
	switch sub {
	case "match":
		if *devices != "" {
			raw, err := os.ReadFile(*devices) // #nosec G304 -- operator-given file
			if err != nil {
				return fail(stderr, err)
			}
			if err := json.Unmarshal(raw, &devs); err != nil {
				return fail(stderr, fmt.Errorf("devices: %w", err))
			}
		}
		for kind, list := range map[string]string{"snmp": *snmp, "show": *show} {
			for _, kv := range splitList(list) {
				host, file, ok := strings.Cut(kv, "=")
				if !ok {
					return fail(stderr, fmt.Errorf("%s: HOST=FILE expected", kv))
				}
				raw, err := os.ReadFile(file) // #nosec G304 -- operator-given file
				if err != nil {
					return fail(stderr, err)
				}
				var d advisories.Device
				if kind == "snmp" {
					d, ok = advisories.FromSNMP(host, string(raw))
				} else {
					d, ok = advisories.FromShowVersion(host, string(raw))
				}
				if !ok {
					fmt.Fprintf(stderr, "%s : version non reconnue dans %s\n", host, file)
					continue
				}
				devs = append(devs, d)
			}
		}
	case "web":
		if *in == "" {
			fs.Usage()
			return exitUsage
		}
		raw, err := os.ReadFile(*in) // #nosec G304 -- operator-given file
		if err != nil {
			return fail(stderr, err)
		}
		sites, err := advisories.FromWebcheck(raw)
		if err != nil {
			return fail(stderr, err)
		}
		for _, s := range sites {
			fmt.Fprintf(stdout, "%s\n", s.Site)
			for _, t := range s.Tech {
				fmt.Fprintf(stdout, "  %-10s %-14s %-10s (%s)\n", t.Kind, t.Name, t.Version, t.Evidence)
			}
		}
		devs, comps = advisories.WebDevices(sites)
	default:
		fs.Usage()
		return exitUsage
	}
	r := advisories.Match(devs, advs, kev, life, time.Now())
	if *cve != "" && len(comps) > 0 {
		raw, err := os.ReadFile(*cve) // #nosec G304 -- operator-given file
		if err != nil {
			return fail(stderr, err)
		}
		ds, err := vuln.ParseDataset(raw)
		if err != nil {
			return fail(stderr, err)
		}
		ms, _ := vuln.Correlate(ds, comps)
		for _, m := range ms {
			fmt.Fprintf(stdout, "  %s %s %s : %s (CVSS %.1f)\n", m.Component.Target, m.Component.Product, m.Component.Version, m.CVE, m.CVSS)
		}
	}
	js, _ := json.MarshalIndent(r, "", "  ")
	sum := sha256.Sum256(js)
	switch *format {
	case "json":
		return writeOut(*out, string(js)+"\n", stdout, stderr)
	case "findings":
		fs, err := advisories.Findings(r, hex.EncodeToString(sum[:]))
		if err != nil {
			return fail(stderr, err)
		}
		var targets []string
		for _, d := range devs {
			targets = append(targets, "host:"+d.Host)
		}
		return writeSet(*out, advisories.Engine, advisories.Technique, targets, []string{hex.EncodeToString(sum[:])}, fs, stdout, stderr)
	case "text":
		var b strings.Builder
		fmt.Fprintf(&b, "GHOST — avis et cycle de vie : %d équipement(s), %d avis lus\n\n", r.Devices, r.Advisories)
		for _, h := range r.Hits {
			kevs := ""
			if len(h.KEV) > 0 {
				kevs = " — EXPLOITÉ ACTIVEMENT (" + strings.Join(h.KEV, ", ") + ")"
			}
			fmt.Fprintf(&b, "• %s : %s %s %s — avis %s (%s)%s\n  %s\n  CVE : %s\n  À faire : %s\n\n", h.Device.Host, h.Device.Vendor, h.Device.Product, h.Device.Version,
				h.Advisory, h.Source, kevs, h.Title, strings.Join(h.CVEs, ", "), h.Remediation)
		}
		for _, l := range r.Life {
			fmt.Fprintf(&b, "• %s : %s %s — %s (fin le %s)\n  À faire : %s\n\n", l.Device.Host, l.Device.Product, l.Device.Version, l.Status.State, l.Status.EOL, l.Remediation)
		}
		if len(r.Hits)+len(r.Life) == 0 {
			b.WriteString("Aucun avis ni fin de support ne concerne les équipements fournis.\n")
		}
		return writeOut(*out, b.String(), stdout, stderr)
	}
	return exitUsage
}
