// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

// Command ghost-trust is GHOST's digital-trust toolkit (docs/ghost/CONFIANCE.md).
//
//	ghost-trust scan     -endpoints a.fr:443,b.fr:8443 [-format text|json] [-out F]   certificates, lifecycle, post-quantum readiness
//	ghost-trust ct       -domain exemple.fr [-issuers "Let's Encrypt,Sectigo"] [-wildcard] [-state F]   Certificate Transparency watch
//	ghost-trust stamp    -in FILE -tsa URL [-roots PEM] [-out FILE.tsr]               RFC 3161 time-stamp
//	ghost-trust verify   -in FILE -tsr FILE.tsr [-roots PEM]                           check a time-stamp
//	ghost-trust ca init  -dir D -org NAME -domains exemple.local[,..] [-ranges 10.0.0.0/8]
//	ghost-trust ca issue -dir D -names web.exemple.local[,10.0.0.5] [-client] [-days 30] -out PREFIX
//	ghost-trust ca revoke -dir D -serial HEX | ca crl -dir D
//	ghost-trust ca ssh   -dir D -pub id_ecdsa.pub -principals alice [-host] [-hours 8] -out id_ecdsa-cert.pub
package main

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/cryptoinv"
	"github.com/SamGhosted/SENTINEL/ghost/internal/trust"
)

func main() { os.Exit(run(context.Background(), os.Args[1:], os.Stdout, os.Stderr)) }

func list(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func roots(path string) (*x509.CertPool, error) {
	if path == "" {
		return nil, nil // system roots
	}
	b, err := os.ReadFile(path) // #nosec G304 G703 -- file named by the operator on the command line or in the configuration
	if err != nil {
		return nil, err
	}
	p := x509.NewCertPool()
	if !p.AppendCertsFromPEM(b) {
		return nil, errors.New("no certificate in " + path)
	}
	return p, nil
}

var levelFR = map[trust.Level]string{trust.High: "ÉLEVÉ", trust.Medium: "MOYEN", trust.Low: "FAIBLE", trust.Info: "INFO"}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "usage: ghost-trust scan|inventory|agility|ct|stamp|verify|ca ...")
		return 2
	}
	cmd := args[0]
	rest := args[1:]
	if cmd == "ca" && len(rest) > 0 {
		cmd, rest = "ca "+rest[0], rest[1:]
	}
	fs := flag.NewFlagSet(cmd, flag.ContinueOnError)
	fs.SetOutput(stderr)
	endpoints := fs.String("endpoints", "", "host:port list")
	domain := fs.String("domain", "", "domain")
	issuers := fs.String("issuers", "", "expected certification authorities (fragments)")
	wildcard := fs.Bool("wildcard", false, "wildcard certificates are expected")
	state := fs.String("state", "", "file keeping the certificates already seen")
	in := fs.String("in", "", "input file")
	tsa := fs.String("tsa", "", "time-stamping authority URL")
	tsr := fs.String("tsr", "", "time-stamp token file")
	rootsPath := fs.String("roots", "", "trusted roots (PEM); default system roots")
	out := fs.String("out", "", "output file (or prefix)")
	format := fs.String("format", "text", "text or json")
	dir := fs.String("dir", "", "authority directory")
	org := fs.String("org", "", "organisation")
	domains := fs.String("domains", "", "permitted domains (name constraints)")
	ranges := fs.String("ranges", "", "permitted IP ranges")
	names := fs.String("names", "", "certificate names")
	client := fs.Bool("client", false, "client certificate (default: server)")
	days := fs.Int("days", 30, "lifetime in days (at most 90)")
	serial := fs.String("serial", "", "serial (hex)")
	pub := fs.String("pub", "", "SSH public key file")
	principals := fs.String("principals", "", "SSH principals")
	host := fs.Bool("host", false, "SSH host certificate (default: user)")
	hours := fs.Int("hours", 8, "SSH certificate lifetime in hours")
	files := fs.String("files", "", "directory of PEM certificates to inventory")
	src := fs.String("src", "", "source tree to inventory the cryptography of")
	asset := fs.String("asset", "", "asset name of -src")
	if fs.Parse(rest) != nil {
		return 2
	}
	fail := func(err error) int { fmt.Fprintln(stderr, "erreur :", err); return 1 }
	write := func(b []byte) int {
		if *out == "" {
			_, _ = stdout.Write(b)
			return 0
		}
		if err := os.WriteFile(*out, b, 0o600); err != nil { // #nosec G703 -- file named by the operator on the command line or in the configuration
			return fail(err)
		}
		return 0
	}
	switch cmd {
	case "scan":
		eps := list(*endpoints)
		if len(eps) == 0 {
			return fail(errors.New("-endpoints requis"))
		}
		p := &trust.Prober{}
		type row struct {
			trust.CertInfo
			Issues []trust.Issue `json:"issues"`
		}
		var rows []row
		for _, e := range eps {
			ci := p.Probe(ctx, e)
			rows = append(rows, row{ci, trust.Assess(ci, time.Now())})
		}
		if *format == "json" {
			b, _ := json.MarshalIndent(rows, "", "  ")
			return write(append(b, '\n'))
		}
		var b strings.Builder
		for _, r := range rows {
			fmt.Fprintf(&b, "%s\n", r.Endpoint)
			if r.Error == "" {
				pq := "non testé"
				if r.PQHybrid != nil {
					pq = map[bool]string{true: "OUI (X25519MLKEM768)", false: "non"}[*r.PQHybrid]
				}
				fmt.Fprintf(&b, "  %s · émis par %s · expire le %s (%d j) · %s · %s %s · post-quantique hybride : %s\n",
					r.Subject, r.Issuer, r.NotAfter.Format("2006-01-02"), int(time.Until(r.NotAfter).Hours()/24), r.Key, r.TLSVersion, r.Cipher, pq)
			}
			for _, i := range r.Issues {
				fmt.Fprintf(&b, "  [%s] %s — %s\n         → %s\n", levelFR[i.Level], i.Title, i.Detail, i.Fix)
			}
			if len(r.Issues) == 0 {
				fmt.Fprintln(&b, "  conforme")
			}
		}
		return write([]byte(b.String()))
	case "inventory":
		// B29: endpoints and files into the certificate book (-state).
		if *state == "" || (*endpoints == "" && *files == "") {
			return fail(errors.New("-state et -endpoints ou -files requis"))
		}
		book, err := trust.OpenBook(*state)
		if err != nil {
			return fail(err)
		}
		var scan []trust.CertInfo
		p := &trust.Prober{}
		for _, e := range list(*endpoints) {
			scan = append(scan, p.Probe(ctx, e))
		}
		if *files != "" {
			fc, err := trust.ScanFiles(*files)
			if err != nil {
				return fail(err)
			}
			scan = append(scan, fc...)
		}
		now := time.Now()
		renewals := book.Update(scan, now)
		if err := book.Save(*state); err != nil {
			return fail(err)
		}
		due := book.Review(now)
		if *format == "json" {
			b, _ := json.MarshalIndent(map[string]any{"renewals": renewals, "due": due, "certificates": len(book.Certs)}, "", "  ")
			return write(append(b, '\n'))
		}
		var b strings.Builder
		fmt.Fprintf(&b, "%d certificat(s) au registre, %d renouvellement(s) prouvé(s) par ce passage\n", len(book.Certs), len(renewals))
		for _, r := range renewals {
			fmt.Fprintf(&b, "  renouvelé : %s (expire désormais le %s, avant le %s)\n", r.Location, r.NewNotAfter.Format("2006-01-02"), r.OldNotAfter.Format("2006-01-02"))
		}
		for _, d := range due {
			owner := d.Owner
			if owner == "" {
				owner = "sans propriétaire"
			}
			fmt.Fprintf(&b, "%s · %s · expire le %s (%d j) · %s\n", d.Subject, owner, d.NotAfter.Format("2006-01-02"), d.DaysLeft, strings.Join(d.Locations, ", "))
			for _, i := range d.Issues {
				fmt.Fprintf(&b, "  [%s] %s — %s\n         → %s\n", levelFR[i.Level], i.Title, i.Detail, i.Fix)
			}
		}
		return write([]byte(b.String()))
	case "agility":
		// B32: cryptography per asset, from the certificate book and code.
		var us []cryptoinv.Usage
		if *state != "" {
			book, err := trust.OpenBook(*state)
			if err != nil {
				return fail(err)
			}
			var cs []trust.CertInfo
			for _, e := range book.Certs {
				for _, l := range e.Locations {
					ci := e.CertInfo
					ci.Endpoint = l
					cs = append(cs, ci)
				}
			}
			us = append(us, cryptoinv.FromCerts(cs)...)
		}
		if *src != "" {
			name := *asset
			if name == "" {
				name = filepath.Base(*src)
			}
			cu, err := cryptoinv.FromCode(*src, name)
			if err != nil {
				return fail(err)
			}
			us = append(us, cu...)
		}
		if *state == "" && *src == "" {
			return fail(errors.New("-state ou -src requis"))
		}
		rep := cryptoinv.Report(us)
		if *format == "json" {
			b, _ := json.MarshalIndent(rep, "", "  ")
			return write(append(b, '\n'))
		}
		var b strings.Builder
		fmt.Fprintln(&b, "Inventaire de crypto-agilité (estimation à faire relire par un cryptographe avant tout engagement)")
		stFR := map[cryptoinv.Status]string{cryptoinv.Broken: "cassé", cryptoinv.Quantum: "vulnérable au quantique", cryptoinv.Acceptable: "acceptable", cryptoinv.PostQuant: "post-quantique"}
		for _, a := range rep {
			fmt.Fprintf(&b, "%s · coût de migration %d · %s\n", a.Asset, a.Cost, a.Summary)
			for _, u := range a.Usages {
				fmt.Fprintf(&b, "  [%s] %s — %s (%s, effort %s)\n", stFR[u.Status], u.Algorithm, u.Where, u.Kind, u.Effort)
			}
		}
		return write([]byte(b.String()))
	case "ct":
		known := map[string]bool{}
		if *state != "" {
			if b, err := os.ReadFile(*state); err == nil { // #nosec G703 -- file named by the operator on the command line or in the configuration
				_ = json.Unmarshal(b, &known)
			}
		}
		es, err := (&trust.CTClient{}).Search(ctx, *domain)
		if err != nil {
			return fail(err)
		}
		alerts, next := trust.Review(es, trust.CTPolicy{Issuers: list(*issuers), AllowWildcard: *wildcard}, known)
		if *state != "" {
			b, _ := json.Marshal(next)
			if err := os.WriteFile(*state, b, 0o600); err != nil { // #nosec G703 -- file named by the operator on the command line or in the configuration
				return fail(err)
			}
		}
		fmt.Fprintf(stdout, "%s : %d certificat(s) en cours de validité dans les journaux publics, %d alerte(s)\n", *domain, len(es), len(alerts))
		for _, a := range alerts {
			fmt.Fprintf(stdout, "  [%s] %s — %s (émis le %s, série %s)\n", levelFR[a.Level], strings.ReplaceAll(a.Entry.Names, "\n", ", "), a.Why, a.Entry.NotBefore.Format("2006-01-02"), a.Entry.Serial)
		}
		return 0
	case "stamp":
		data, err := os.ReadFile(*in) // #nosec G703 -- file named by the operator on the command line or in the configuration
		if err != nil {
			return fail(err)
		}
		rp, err := roots(*rootsPath)
		if err != nil {
			return fail(err)
		}
		tok, st, err := (&trust.TSAClient{URL: *tsa, Roots: rp}).Request(ctx, data)
		if err != nil {
			return fail(err)
		}
		dst := *out
		if dst == "" {
			dst = *in + ".tsr"
		}
		if err := os.WriteFile(dst, tok, 0o644); err != nil { // #nosec G306 G703 -- a time-stamp token is public evidence
			return fail(err)
		}
		fmt.Fprintf(stdout, "horodaté le %s par %s (jeton %s)\n", st.Time.Format(time.RFC3339), st.Authority, dst)
		return 0
	case "verify":
		data, err := os.ReadFile(*in) // #nosec G703 -- file named by the operator on the command line or in the configuration
		if err != nil {
			return fail(err)
		}
		tok, err := os.ReadFile(*tsr) // #nosec G703 -- file named by the operator on the command line or in the configuration
		if err != nil {
			return fail(err)
		}
		rp, err := roots(*rootsPath)
		if err != nil {
			return fail(err)
		}
		st, err := trust.Verify(tok, data, rp, time.Now())
		if err != nil {
			return fail(err)
		}
		fmt.Fprintf(stdout, "VALIDE : ce fichier existait tel quel le %s (autorité : %s, empreinte %s)\n", st.Time.Format(time.RFC3339), st.Authority, st.Digest)
		return 0
	case "ca init":
		ca, err := trust.InitCA(*dir, *org, list(*domains), list(*ranges), 0)
		if err != nil {
			return fail(err)
		}
		fmt.Fprintf(stdout, "autorité créée (%s), valable jusqu'au %s, limitée à : %s %s\nclé : %s/ca.key (secrète, à sauvegarder hors ligne)\n",
			ca.Cert.Subject.CommonName, ca.Cert.NotAfter.Format("2006-01-02"), *domains, *ranges, *dir)
		return 0
	case "ca issue":
		ca, err := trust.OpenCA(*dir)
		if err != nil {
			return fail(err)
		}
		p := trust.Server
		if *client {
			p = trust.Client
		}
		cp, kp, rec, err := ca.Issue(list(*names), p, time.Duration(*days)*24*time.Hour)
		if err != nil {
			return fail(err)
		}
		if *out == "" {
			return fail(errors.New("-out PRÉFIXE requis (écrit PRÉFIXE.crt et PRÉFIXE.key)"))
		}
		if err := os.WriteFile(*out+".crt", cp, 0o644); err != nil { // #nosec G306 G703 -- certificate
			return fail(err)
		}
		if err := os.WriteFile(*out+".key", kp, 0o600); err != nil { // #nosec G703 -- file named by the operator on the command line or in the configuration
			return fail(err)
		}
		fmt.Fprintf(stdout, "certificat %s (%s) série %s, valable jusqu'au %s\n", strings.Join(rec.Names, ", "), rec.Purpose, rec.Serial, rec.NotAfter.Format("2006-01-02"))
		return 0
	case "ca revoke":
		ca, err := trust.OpenCA(*dir)
		if err != nil {
			return fail(err)
		}
		if err := ca.Revoke(*serial); err != nil {
			return fail(err)
		}
		fmt.Fprintln(stdout, "révoqué ; liste de révocation re-signée :", *dir+"/ca.crl")
		return 0
	case "ca crl":
		ca, err := trust.OpenCA(*dir)
		if err != nil {
			return fail(err)
		}
		if err := ca.CRL(); err != nil {
			return fail(err)
		}
		fmt.Fprintln(stdout, "liste de révocation re-signée (valable 7 jours) :", *dir+"/ca.crl")
		return 0
	case "ca ssh":
		ca, err := trust.OpenCA(*dir)
		if err != nil {
			return fail(err)
		}
		k, err := os.ReadFile(*pub) // #nosec G703 -- file named by the operator on the command line or in the configuration
		if err != nil {
			return fail(err)
		}
		c, err := ca.SignSSH(k, *host, list(*principals), time.Duration(*hours)*time.Hour)
		if err != nil {
			return fail(err)
		}
		return write(c)
	}
	fmt.Fprintln(stderr, "usage: ghost-trust scan|inventory|agility|ct|stamp|verify|ca ...")
	return 2
}
