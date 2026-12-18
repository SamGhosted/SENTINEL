// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/SamGhosted/SENTINEL/ghost/internal/pqsig"
	"io"
	"net/http"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/threatintel"
	"github.com/SamGhosted/SENTINEL/ghost/internal/vuln"
)

// cmdIntel is the threat intelligence engine (docs/ghost/VEILLE-MENACES.md):
//
//	ghostd intel keygen -out KEY [-pub TRUST.json -key-id ID]
//	ghostd intel build  -key KEY -key-id ID -out PACK.json [-products P,..] [-from INVENTORY.json,..] [-cvedata FILE] [-prev PACK.json] [-no-nvd]
//	ghostd intel verify -pack PACK.json -trust TRUST.json
//	ghostd intel match  -pack PACK.json -trust TRUST.json -in INVENTORY.json [-prev PACK.json] [-format text|json] [-out FILE]
//
// build is the only network step (KEV, EPSS, NVD; NVD_API_KEY optional);
// verify and match are offline and refuse a pack whose signature does not
// verify.
func cmdIntel(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "usage: ghostd intel keygen|build|verify|match ... (docs/ghost/VEILLE-MENACES.md)")
		return exitUsage
	}
	switch args[0] {
	case "keygen":
		return intelKeygen(args[1:], stdout, stderr)
	case "build":
		return intelBuild(ctx, args[1:], stdout, stderr)
	case "verify":
		return intelVerify(args[1:], stdout, stderr)
	case "match":
		return intelMatch(args[1:], stdout, stderr)
	}
	fmt.Fprintln(stderr, "usage: ghostd intel keygen|build|verify|match ...")
	return exitUsage
}

func intelKeygen(args []string, stdout, stderr io.Writer) int {
	fs := newFlags("intel keygen", stderr)
	out := fs.String("out", "", "private key `file` to create (0600)")
	pub := fs.String("pub", "", "trust `file` to write with the public key (for the installations)")
	keyID := fs.String("key-id", "intel-1", "key identifier")
	use := fs.String("use", "intel", "what the trust file is for: intel, release, approval or updater (post-quantum key derived for that use)")
	if fs.Parse(args) != nil || *out == "" || pqLabels[*use] == "" {
		return exitUsage
	}
	p, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return fail(stderr, err)
	}
	f, err := os.OpenFile(*out, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return fail(stderr, err)
	}
	_, err = f.WriteString(base64.StdEncoding.EncodeToString(priv) + "\n")
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return fail(stderr, err)
	}
	if *pub != "" {
		// The installations trust the hybrid key (post-quantum).
		hp, err := publicFor(priv, pqLabels[*use], false)
		if err != nil {
			return fail(stderr, err)
		}
		_ = p
		b, _ := json.MarshalIndent(map[string]any{"keys": []map[string]string{{"key_id": *keyID, "public_key": base64.StdEncoding.EncodeToString(hp)}}}, "", "  ")
		if err := os.WriteFile(*pub, append(b, '\n'), 0o644); err != nil { // #nosec G306 -- public key
			return fail(stderr, err)
		}
	}
	fmt.Fprintf(stdout, "key %s written to %s (keep it offline; back it up)\n", *keyID, *out)
	return exitOK
}

func readKey(path string) (ed25519.PrivateKey, error) {
	b, err := os.ReadFile(path) // #nosec G304 -- file named by the operator on the command line or in the configuration
	if err != nil {
		return nil, err
	}
	k, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(b)))
	if err != nil || len(k) != ed25519.PrivateKeySize {
		return nil, errors.New("the key file must hold a base64 Ed25519 private key")
	}
	return ed25519.PrivateKey(k), nil
}

func readPack(path string, trusted threatintel.Trusted) (*threatintel.Pack, error) {
	raw, err := os.ReadFile(path) // #nosec G304 -- file named by the operator on the command line or in the configuration
	if err != nil {
		return nil, err
	}
	p, err := threatintel.Open(raw, trusted)
	if err != nil {
		return nil, err
	}
	return &p, nil
}

func readTrust(path string) (threatintel.Trusted, error) {
	if path == "" {
		return nil, errors.New("-trust is required: a pack is only used once its signature verifies")
	}
	raw, err := os.ReadFile(path) // #nosec G304 -- file named by the operator on the command line or in the configuration
	if err != nil {
		return nil, err
	}
	return threatintel.ParseTrusted(raw)
}

func intelBuild(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := newFlags("intel build", stderr)
	key := fs.String("key", "", "pack signing key `file` (ghostd intel keygen)")
	keyID := fs.String("key-id", "intel-1", "key identifier")
	out := fs.String("out", "", "pack `file` to write")
	products := fs.String("products", "", "products to cover, comma-separated (nginx,openssh,...)")
	from := fs.String("from", "", "inventories (netmap or host-audit JSON), comma-separated: their products are covered")
	cvedata := fs.String("cvedata", "", "an existing ghost.cvedata.v1 file to merge (e.g. from ghostd cve update, OSV)")
	classical := fs.Bool("classical", false, "sign with Ed25519 alone (installations not yet migrated)")
	prevPath := fs.String("prev", "", "previous pack (its version is recorded; its trust is not needed)")
	noNVD := fs.Bool("no-nvd", false, "skip NVD (KEV and EPSS only, plus -cvedata)")
	if fs.Parse(args) != nil || *key == "" || *out == "" {
		return exitUsage
	}
	priv, err := readKey(*key)
	if err != nil {
		return fail(stderr, err)
	}
	now := time.Now().UTC()
	set := map[string]bool{}
	for _, p := range strings.Split(*products, ",") {
		if p = strings.ToLower(strings.TrimSpace(p)); p != "" {
			set[p] = true
		}
	}
	for _, f := range strings.Split(*from, ",") {
		if f = strings.TrimSpace(f); f == "" {
			continue
		}
		raw, err := os.ReadFile(f) // #nosec G304 -- file named by the operator on the command line or in the configuration
		if err != nil {
			return fail(stderr, err)
		}
		comps, _, err := vuln.ComponentsFromNetmap(raw)
		if err != nil {
			if comps, _, err = vuln.ComponentsFromHostaudit(raw); err != nil {
				return fail(stderr, fmt.Errorf("%s: neither a network map nor a host audit", f))
			}
		}
		for _, c := range comps {
			set[c.Product] = true
		}
	}
	var list []string
	for p := range set {
		list = append(list, p)
	}
	sort.Strings(list)
	in := threatintel.Inputs{Now: now}
	client := &http.Client{Timeout: 120 * time.Second}
	kev, ks, err := threatintel.FetchKEV(ctx, client, "", now)
	if err != nil {
		return fail(stderr, err)
	}
	epss, es, err := threatintel.FetchEPSS(ctx, client, "", now)
	if err != nil {
		return fail(stderr, err)
	}
	in.KEV, in.EPSS, in.Sources = kev, epss, []threatintel.Source{ks, es}
	if !*noNVD && len(list) > 0 {
		n := &threatintel.NVD{Client: client, APIKey: os.Getenv("NVD_API_KEY")}
		fmt.Fprintf(stderr, "NVD: %d product(s), a few seconds each without NVD_API_KEY...\n", len(list))
		entries, summ, uncov, err := n.Fetch(ctx, list)
		if err != nil {
			return fail(stderr, err)
		}
		in.Entries, in.Summ, in.Uncov = entries, summ, uncov
		in.Sources = append(in.Sources, threatintel.Source{Name: "NVD API 2.0", URL: "https://services.nvd.nist.gov/rest/json/cves/2.0",
			Fetched: now, Count: len(entries), Version: strings.Join(list, ",")})
	}
	if *cvedata != "" {
		raw, err := os.ReadFile(*cvedata)
		if err != nil {
			return fail(stderr, err)
		}
		d, err := vuln.ParseDataset(raw)
		if err != nil {
			return fail(stderr, err)
		}
		in.Entries = append(in.Entries, d.Entries...)
		in.Sources = append(in.Sources, threatintel.Source{Name: "cvedata file", URL: *cvedata, Fetched: now, Count: len(d.Entries)})
	}
	if *prevPath != "" {
		raw, err := os.ReadFile(*prevPath)
		if err != nil {
			return fail(stderr, err)
		}
		var prev threatintel.Pack
		if err := json.Unmarshal(raw, &prev); err != nil {
			return fail(stderr, fmt.Errorf("previous pack: %w", err))
		}
		in.Previous = &prev
	}
	p, err := threatintel.Build(in)
	if err != nil {
		return fail(stderr, err)
	}
	if *classical {
		p.Sign(*keyID, priv)
	} else {
		hk, err := pqsig.FromEd25519(priv, labelIntel)
		if err != nil {
			return fail(stderr, err)
		}
		if err := p.SignHybridAs(*keyID, hk); err != nil {
			return fail(stderr, err)
		}
	}
	b, _ := json.Marshal(p)
	if err := os.WriteFile(*out, b, 0o644); err != nil { // #nosec G306 -- a signed public document
		return fail(stderr, err)
	}
	fmt.Fprintf(stdout, "pack %s: %d CVE entries, %d KEV, %d EPSS scores, %d uncovered product(s); signed by %s -> %s\n",
		p.Version, len(p.CVEData.Entries), len(p.KEV), len(p.EPSS), len(p.Uncovered), *keyID, *out)
	return exitOK
}

func intelVerify(args []string, stdout, stderr io.Writer) int {
	fs := newFlags("intel verify", stderr)
	pack := fs.String("pack", "", "pack `file`")
	trust := fs.String("trust", "", "trust `file` (public keys)")
	if fs.Parse(args) != nil || *pack == "" {
		return exitUsage
	}
	t, err := readTrust(*trust)
	if err != nil {
		return fail(stderr, err)
	}
	p, err := readPack(*pack, t)
	if err != nil {
		return fail(stderr, err)
	}
	fmt.Fprintf(stdout, "valid pack %s (previous %s), signed by %s, digest %s\n", p.Version, orNone(p.Previous), p.Signature.KeyID, p.Digest())
	for _, s := range p.Sources {
		fmt.Fprintf(stdout, "  source %s %s, %d items, fetched %s\n", s.Name, s.Version, s.Count, s.Fetched.Format(time.RFC3339))
	}
	return exitOK
}

func orNone(s string) string {
	if s == "" {
		return "none"
	}
	return s
}

func intelMatch(args []string, stdout, stderr io.Writer) int {
	fs := newFlags("intel match", stderr)
	pack := fs.String("pack", "", "pack `file`")
	trust := fs.String("trust", "", "trust `file` (public keys)")
	in := fs.String("in", "", "inventory (netmap or host-audit JSON)")
	prevPath := fs.String("prev", "", "previous pack (marks what is new)")
	format := fs.String("format", "text", "text (plain French) or json")
	outPath := fs.String("out", "", "write to this `file` instead of standard output")
	if fs.Parse(args) != nil || *pack == "" || *in == "" || (*format != "text" && *format != "json") {
		return exitUsage
	}
	t, err := readTrust(*trust)
	if err != nil {
		return fail(stderr, err)
	}
	p, err := readPack(*pack, t)
	if err != nil {
		return fail(stderr, err)
	}
	var prev *threatintel.Pack
	if *prevPath != "" {
		if prev, err = readPack(*prevPath, t); err != nil {
			return fail(stderr, fmt.Errorf("previous pack: %w", err))
		}
	}
	inv, err := os.ReadFile(*in)
	if err != nil {
		return fail(stderr, err)
	}
	r, err := threatintel.Match(*p, inv, prev, nil, time.Now())
	if err != nil {
		return fail(stderr, err)
	}
	var b []byte
	if *format == "json" {
		b, _ = json.MarshalIndent(r, "", "  ")
		b = append(b, '\n')
	} else {
		b = []byte(intelText(r))
	}
	if *outPath != "" {
		if err := os.WriteFile(*outPath, b, 0o600); err != nil { // #nosec G703 -- file named by the operator on the command line or in the configuration
			return fail(stderr, err)
		}
		return exitOK
	}
	_, _ = stdout.Write(b)
	return exitOK
}

// intelText is the plain-language report: the threats that concern this
// inventory, new ones first, then what could not be assessed.
func intelText(r threatintel.Report) string {
	var b strings.Builder
	w := func(f string, a ...any) { fmt.Fprintf(&b, f, a...) }
	w("GHOST — menaces qui vous concernent (paquet %s)\n", r.Pack)
	if r.Previous != "" {
		w("Comparé au paquet précédent %s : %d faiblesse(s) exploitée(s) nouvelle(s) vous concerne(nt).\n", r.Previous, len(r.NewKEV))
	}
	if r.Freshness.Stale {
		w("ATTENTION : renseignement incomplet ou ancien (%s). Le bilan est moins sûr.\n", strings.Join(r.Freshness.Notes, " ; "))
	}
	w("\nÀ TRAITER : %d\n", len(r.Exposures))
	if len(r.Exposures) == 0 {
		w("  Aucune faiblesse connue des sources du paquet ne correspond aux versions vues.\n")
	}
	for _, x := range r.Exposures {
		tag := ""
		if x.New {
			tag = " [NOUVEAU]"
		}
		w("\n• %s%s — priorité %s — à traiter %s\n", x.CVE, tag, x.Priority, x.Plain.Urgency)
		w("  Ce qui est concerné : %s\n", x.Plain.What)
		w("  Pourquoi c'est important : %s\n", x.Plain.Consequence)
		w("  Que faire : %s\n", x.Plain.Action)
		w("  À vérifier : c'est une hypothèse fondée sur la version annoncée. Vérification proposée : %s/%s (%s), %s.\n",
			x.Proposal.RedEngine, x.Proposal.RedTechnique, x.Proposal.RedLevel, x.Proposal.RedWhy)
		if len(x.Proposal.BlueRules) > 0 {
			w("  Surveillance proposée : %s (%s).\n", strings.Join(x.Proposal.BlueRules, ", "), x.Proposal.BlueWhy)
		}
		w("  Sources : %s\n", strings.Join(x.References, " "))
	}
	if len(r.Unassessed) > 0 {
		w("\nNON ÉVALUÉ (inconnu, pas « sûr ») : %d\n", len(r.Unassessed))
		for _, u := range r.Unassessed {
			w("  • %s %s sur %s : %s\n", u.Component.Product, u.Component.Version, u.Component.Target, u.Reason)
		}
	}
	w("\nRien n'a été appliqué : les vérifications et surveillances proposées attendent votre décision.\n")
	return b.String()
}
