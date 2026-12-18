// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/app"
	"github.com/SamGhosted/SENTINEL/ghost/internal/audit"
	"github.com/SamGhosted/SENTINEL/ghost/internal/forensics"
)

// cmdForensics is the digital investigation (evolution E25,
// docs/ghost/INVESTIGATION-NUMERIQUE.md). Every acquisition and every
// access is journaled before it happens (fail closed); the evidence is
// stored encrypted under -data.
//
//	ghostd forensics collect  -case C -from DIR -host H [-os linux|windows] [-image] -admin NAME -reason TEXT [-only a,b]
//	ghostd forensics register -case C -kind disk|memory|document -name N -origin O -sha256 H -tool T -admin NAME [-blocker B] [-seal S] [-kept-at PLACE]
//	ghostd forensics list     -case C
//	ghostd forensics analyse  -case C -admin NAME [-ioc FILE.json] [-flows FILE.jsonl] [-known CIDR,..] [-title T] [-incident ID] [-nis2 REF] [-out DIR]
//	ghostd forensics verify   -case C
func cmdForensics(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "usage: ghostd forensics collect|register|list|analyse|verify ...")
		return exitUsage
	}
	sub, args := args[0], args[1:]
	fs := newFlags("forensics "+sub, stderr)
	data := fs.String("data", envOr("GHOST_DATA_DIR", ".ghost-dev"), "data directory (journal, evidence locker)")
	key := fs.String("key", os.Getenv("GHOST_SIGNING_KEY_FILE"), "journal signing key `file`")
	lockerKey := fs.String("locker-key", os.Getenv("GHOST_FORENSICS_KEY_FILE"), "evidence encryption key `file` (32 bytes; created if missing); default DATA/forensics.key")
	caseID := fs.String("case", "", "investigation case identifier")
	admin := fs.String("admin", "", "administrator deciding or acting")
	reason := fs.String("reason", "", "reason of the collection")
	from := fs.String("from", "", "collector output directory, or the root of an image mounted read only (-image)")
	host := fs.String("host", "", "examined machine")
	osName := fs.String("os", "linux", "linux or windows")
	image := fs.Bool("image", false, "-from is the root of a disk image mounted read only")
	only := fs.String("only", "", "artefacts to collect, comma-separated (default all)")
	kind := fs.String("kind", "", "disk, memory or document")
	name := fs.String("name", "", "item name")
	origin := fs.String("origin", "", "device or machine of origin")
	sha := fs.String("sha256", "", "SHA-256 of the image")
	tool := fs.String("tool", "", "acquisition tool and version")
	blocker := fs.String("blocker", "", "write blocker used (disk)")
	seal := fs.String("seal", "", "physical seal number")
	keptAt := fs.String("kept-at", "", "where the image is kept")
	ioc := fs.String("ioc", "", "indicators file (JSON: ips, domains, sha256, strings)")
	flows := fs.String("flows", "", "flow records (JSON lines: time, src, dst, port, bytes)")
	known := fs.String("known", "", "usual outbound destinations (addresses or networks)")
	title := fs.String("title", "", "title of the investigation file")
	incident := fs.String("incident", "", "incident case (E16)")
	nis2 := fs.String("nis2", "", "NIS2 register reference")
	out := fs.String("out", "", "directory for the sealed file (analyse)")
	if fs.Parse(args) != nil || *caseID == "" {
		fs.Usage()
		return exitUsage
	}
	led, pubPath, err := openHostAuditLedger(*data, *key, false)
	if err != nil {
		return fail(stderr, fmt.Errorf("journal unavailable, nothing done: %w", err))
	}
	defer led.Close()
	kp := *lockerKey
	if kp == "" {
		kp = filepath.Join(*data, "forensics.key")
	}
	lk, err := forensics.OpenLocker(filepath.Join(*data, "forensics"), mustLockerKey(kp, stderr), led, nil)
	if err != nil {
		return fail(stderr, err)
	}
	defer led.Checkpoint(ctx) //nolint:errcheck // best effort seal on exit; each entry is already durable
	switch sub {
	case "collect":
		if *from == "" || *host == "" || *admin == "" || *reason == "" {
			fs.Usage()
			return exitUsage
		}
		arts := forensics.LinuxArtefacts
		if *osName == "windows" {
			arts = forensics.WindowsArtefacts
		}
		var src forensics.Source = forensics.CollectorDir{Name: *host, Root: *from}
		tl := "collect-forensic-" + *osName
		if *image {
			src, tl = forensics.DirSource{Name: *host, Root: *from}, "ghostd forensics (image montée en lecture seule)"
		}
		var scope []string
		if *only != "" {
			scope = strings.Split(*only, ",")
		}
		got, err := forensics.Collect(ctx, lk, src, arts, forensics.Decision{Case: *caseID, Admin: *admin, Reason: *reason, Scope: scope}, tl)
		if err != nil {
			return fail(stderr, err)
		}
		for _, it := range got.Items {
			fmt.Fprintf(stdout, "%s  %-16s %s\n", it.ID, it.Name, it.SHA256)
		}
		for a, why := range got.Missing {
			fmt.Fprintf(stdout, "absent : %s (%s)\n", a, why)
		}
		return exitOK
	case "register":
		it, err := lk.Register(ctx, forensics.Item{Case: *caseID, Kind: *kind, Name: *name, Origin: *origin, Author: *admin, Tool: *tool, SHA256: strings.ToLower(*sha),
			Blocker: *blocker, Seal: *seal, External: *keptAt, Effect: "acquisition faite hors de GHOST, par l'outil déclaré"})
		if err != nil {
			return fail(stderr, err)
		}
		fmt.Fprintf(stdout, "%s enregistré (registre n° %d)\n", it.ID, it.LedgerSeq)
		return exitOK
	case "list":
		j, _ := json.MarshalIndent(lk.Items(*caseID), "", "  ")
		return writeOut("", string(j)+"\n", stdout, stderr)
	case "verify", "analyse":
		if _, err := led.Checkpoint(ctx); err != nil && !errors.Is(err, audit.ErrNothingToCheckpoint) {
			return fail(stderr, err)
		}
		pemPub, err := os.ReadFile(pubPath) // #nosec G304 G703 -- file named by the operator on the command line or in the configuration
		if err != nil {
			return fail(stderr, err)
		}
		keys, err := audit.ParseLedgerKeysPEM(pemPub)
		if err != nil {
			return fail(stderr, err)
		}
		checks, err := lk.VerifyAgainstLedger(filepath.Join(*data, hostAuditLedgerDir), keys, *caseID)
		if err != nil {
			return fail(stderr, err)
		}
		if sub == "verify" {
			bad := 0
			for _, c := range checks {
				st := "conforme"
				if !c.OK {
					st, bad = "ÉCHEC", bad+1
				}
				fmt.Fprintf(stdout, "%s : %s — %s\n", c.Item, st, c.Detail)
			}
			if bad > 0 {
				return exitError
			}
			return exitOK
		}
		if *admin == "" {
			fs.Usage()
			return exitUsage
		}
		o := forensics.AnalyseOptions{Title: *title, Incident: *incident, NIS2: *nis2}
		if *ioc != "" {
			b, err := os.ReadFile(*ioc) // #nosec G304 -- operator-given file
			if err != nil {
				return fail(stderr, err)
			}
			if err := json.Unmarshal(b, &o.Indicators); err != nil {
				return fail(stderr, err)
			}
		}
		if *flows != "" {
			b, err := os.ReadFile(*flows) // #nosec G304 -- operator-given file
			if err != nil {
				return fail(stderr, err)
			}
			for _, ln := range strings.Split(string(b), "\n") {
				var f forensics.Flow
				if json.Unmarshal([]byte(ln), &f) == nil && f.Dst != "" {
					o.Flows = append(o.Flows, f)
				}
			}
		}
		if *known != "" {
			o.Exfil.Known = strings.Split(*known, ",")
		}
		d, err := forensics.Analyse(ctx, lk, *caseID, *admin, o)
		if err != nil {
			return fail(stderr, err)
		}
		d.Checks = checks
		if *out == "" {
			return writeOut("", d.Text(), stdout, stderr)
		}
		priv, _, err := app.LoadOrCreateKey(signingKeyPath(*data, *key))
		if err != nil {
			return fail(stderr, err)
		}
		js, txt, sj, st, err := d.Export(priv, time.Now())
		if err != nil {
			return fail(stderr, err)
		}
		if err := os.MkdirAll(*out, 0o700); err != nil {
			return fail(stderr, err)
		}
		sjb, _ := json.MarshalIndent(sj, "", "  ")
		stb, _ := json.MarshalIndent(st, "", "  ")
		base := filepath.Join(*out, "dossier-"+*caseID)
		for p, b := range map[string][]byte{base + ".json": js, base + ".json.seal": sjb, base + ".txt": txt, base + ".txt.seal": stb} {
			if err := os.WriteFile(p, b, 0o600); err != nil {
				return fail(stderr, err)
			}
		}
		if _, err := led.Append(ctx, audit.Event{Time: time.Now().UTC(), Actor: *admin, Kind: "forensics.dossier", RequestID: *caseID,
			Data: map[string]string{"case": *caseID, "json_sha256": sj.FileSHA, "text_sha256": st.FileSHA}}); err != nil {
			return fail(stderr, err)
		}
		fmt.Fprintf(stdout, "dossier scellé : %s.json et %s.txt (avec .seal)\n", base, base)
		return exitOK
	}
	fs.Usage()
	return exitUsage
}

func signingKeyPath(data, key string) string {
	if key != "" {
		return key
	}
	return filepath.Join(data, "dev-signing.key")
}

// mustLockerKey reads the evidence key, creating it (0600) on first use.
func mustLockerKey(p string, stderr io.Writer) []byte {
	b, err := os.ReadFile(p) // #nosec G304 G703 -- operator key file
	if err == nil && len(b) == 32 {
		return b
	}
	if os.IsNotExist(err) {
		k, err := forensics.NewKey()
		if err == nil {
			if err = os.MkdirAll(filepath.Dir(p), 0o700); err == nil { // #nosec G703 -- file named by the operator on the command line or in the configuration
				if err = os.WriteFile(p, k, 0o600); err == nil { // #nosec G703 -- file named by the operator on the command line or in the configuration
					fmt.Fprintf(stderr, "clé de chiffrement des preuves créée : %s (à sauvegarder dans le coffre)\n", p)
					return k
				}
			}
		}
	}
	return nil // OpenLocker refuses a missing key
}
