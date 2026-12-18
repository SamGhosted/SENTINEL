// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

// Command ghost-pme gathers GHOST's additions for European SMEs
// (docs/ghost/BLUE-PME.md):
//
//	ghost-pme domain -domain example.fr -operator NAME [-format text|json] [-out FILE] [-data DIR]
//	ghost-pme conformite -framework nis2|assurance [-org ANSWERS.json] [-config EXPORT.json,..] [-domain-report R.json] [-format text|json]
//
// "domain" reads public DNS records and the certificate of the domain's
// own website; it is journaled before any query (fail closed).
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"github.com/SamGhosted/SENTINEL/ghost/internal/pqtls"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/app"
	"github.com/SamGhosted/SENTINEL/ghost/internal/audit"
	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/conformite"
	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/domaincheck"
	"github.com/SamGhosted/SENTINEL/ghost/internal/confaudit"
	"github.com/SamGhosted/SENTINEL/ghost/internal/orgaudit"
)

func main() { os.Exit(run(context.Background(), os.Args[1:], os.Stdout, os.Stderr)) }

func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "usage: ghost-pme domain|conformite ...")
		return 2
	}
	switch args[0] {
	case "domain":
		return cmdDomain(ctx, args[1:], stdout, stderr)
	case "conformite":
		return cmdConformite(args[1:], stdout, stderr)
	}
	fmt.Fprintln(stderr, "usage: ghost-pme domain|conformite ...")
	return 2
}

func fetchCert(ctx context.Context, host string) (*x509.Certificate, error) {
	d := tls.Dialer{NetDialer: &net.Dialer{Timeout: 8 * time.Second}, Config: pqtls.Prefer(&tls.Config{
		ServerName: host, MinVersion: tls.VersionTLS12,
		// The leaf is read even when invalid so that expiry or a wrong name
		// can be reported; the chain is verified just below.
		InsecureSkipVerify: true, // #nosec G402 -- read-only inspection of the client's own certificate, verified by hand
	})}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	c, err := d.DialContext(ctx, "tcp", net.JoinHostPort(host, "443"))
	if err != nil {
		return nil, err
	}
	defer c.Close()
	certs := c.(*tls.Conn).ConnectionState().PeerCertificates
	if len(certs) == 0 {
		return nil, errors.New("no certificate")
	}
	inter := x509.NewCertPool()
	for _, x := range certs[1:] {
		inter.AddCert(x)
	}
	// Chain check at the leaf's own validity time, so expiry and name are
	// reported by the package with their own wording.
	if _, err := certs[0].Verify(x509.VerifyOptions{Intermediates: inter, CurrentTime: certs[0].NotBefore.Add(time.Minute)}); err != nil {
		return nil, fmt.Errorf("chaîne de certificats non reconnue : %v", err)
	}
	return certs[0], nil
}

func cmdDomain(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("ghost-pme domain", flag.ContinueOnError)
	fs.SetOutput(stderr)
	domain := fs.String("domain", "", "domain of the organisation (example.fr)")
	operator := fs.String("operator", "", "person running the check")
	format := fs.String("format", "text", "text or json")
	out := fs.String("out", "", "write to this `file`")
	data := fs.String("data", ".ghost-dev", "journal directory")
	if fs.Parse(args) != nil || *domain == "" || *operator == "" {
		fs.Usage()
		return 2
	}
	if err := journal(ctx, *data, *operator, "domaincheck.start", map[string]string{"domain": *domain, "mode": "public DNS and own certificate, read-only"}); err != nil {
		fmt.Fprintln(stderr, "error: journal unavailable, nothing queried:", err)
		return 1
	}
	r, err := domaincheck.Run(ctx, *domain, domaincheck.Options{Resolver: net.DefaultResolver, Cert: fetchCert, Now: time.Now()})
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 1
	}
	var s string
	if *format == "json" {
		b, _ := json.MarshalIndent(r, "", "  ")
		s = string(b) + "\n"
	} else {
		var b strings.Builder
		fmt.Fprintf(&b, "GHOST — domaine %s — %s\n", r.Domain, r.CheckedAt.Format("2006-01-02 15:04 MST"))
		fmt.Fprintf(&b, "Messagerie protégée contre l'usurpation : %s ; domaines ressemblants essayés : %d\n", map[bool]string{true: "oui", false: "NON"}[r.EmailOK], r.Tried)
		lv := map[domaincheck.Level]string{"high": "ÉLEVÉ", "medium": "MOYEN", "low": "FAIBLE", "info": "INFO", "ok": "OK"}
		for _, c := range r.Checks {
			fmt.Fprintf(&b, "\n[%s] %s\n  Constaté : %s\n", lv[c.Level], c.Title, c.Observed)
			if c.Level != domaincheck.OK {
				fmt.Fprintf(&b, "  Risque : %s\n  À faire : %s\n", c.Risk, c.Remediation)
			}
		}
		s = b.String()
	}
	if *out != "" {
		if err := os.WriteFile(*out, []byte(s), 0o600); err != nil {
			fmt.Fprintln(stderr, "error:", err)
			return 1
		}
	} else {
		fmt.Fprint(stdout, s)
	}
	_ = journal(ctx, *data, *operator, "domaincheck.done", map[string]string{"domain": r.Domain, "checks": fmt.Sprint(len(r.Checks)), "lookalikes": fmt.Sprint(len(r.Lookalikes))})
	return 0
}

func cmdConformite(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("ghost-pme conformite", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fw := fs.String("framework", "nis2", "nis2, assurance, dora or soc2")
	orgPath := fs.String("org", "", "organisational answers (ghost.orgaudit.answers.v1)")
	config := fs.String("config", "", "collector exports, comma-separated")
	domRep := fs.String("domain-report", "", "JSON report of \"ghost-pme domain -format json\"")
	format := fs.String("format", "text", "text or json")
	if fs.Parse(args) != nil || conformite.Requirements(*fw) == nil {
		fs.Usage()
		return 2
	}
	fail := func(err error) int { fmt.Fprintln(stderr, "error:", err); return 1 }
	var org *orgaudit.Report
	if *orgPath != "" {
		raw, err := os.ReadFile(*orgPath)
		if err != nil {
			return fail(err)
		}
		r, err := orgaudit.Evaluate(raw)
		if err != nil {
			return fail(err)
		}
		org = &r
	}
	var conf []confaudit.Report
	for _, f := range strings.Split(*config, ",") {
		if f = strings.TrimSpace(f); f == "" {
			continue
		}
		raw, err := os.ReadFile(f) // #nosec G304 -- file named by the operator on the command line or in the configuration
		if err != nil {
			return fail(err)
		}
		r, err := confaudit.Audit(raw)
		if err != nil {
			return fail(err)
		}
		conf = append(conf, r)
	}
	extra := map[string]bool{}
	if *domRep != "" {
		raw, err := os.ReadFile(*domRep)
		if err != nil {
			return fail(err)
		}
		var d domaincheck.Report
		if err := json.Unmarshal(raw, &d); err != nil || d.Format != domaincheck.ReportFormat {
			return fail(errors.New("not a domain report"))
		}
		extra["email"] = d.EmailOK
	}
	res := conformite.Evaluate(*fw, org, conf, extra)
	if *format == "json" {
		b, _ := json.MarshalIndent(res, "", "  ")
		fmt.Fprintln(stdout, string(b))
		return 0
	}
	title := map[string]string{conformite.NIS2: "NIS2 — mesures de l'article 21, paragraphe 2", conformite.Insurance: "Exigences courantes des assureurs cyber"}[*fw]
	fmt.Fprintf(stdout, "GHOST — %s\n%d couvert(s), %d partiel(s), %d écart(s), %d non évalué(s)\n", title,
		res.Counts[conformite.Covered], res.Counts[conformite.Partial], res.Counts[conformite.Gap], res.Counts[conformite.NotAssessed])
	for _, l := range res.Lines {
		fmt.Fprintf(stdout, "\n[%s] %s — %s\n", strings.ToUpper(l.Status), l.ID, l.Title)
		for _, e := range l.Evidence {
			fmt.Fprintf(stdout, "  ✔ %s\n", e)
		}
		for _, g := range l.Gaps {
			fmt.Fprintf(stdout, "  ✖ %s\n", g)
		}
	}
	fmt.Fprintln(stdout, "\nAide à la préparation d'un contrôle ou d'un questionnaire d'assurance ; ne vaut pas certification.")
	return 0
}

func journal(ctx context.Context, data, actor, kind string, d map[string]string) (err error) {
	if err := os.MkdirAll(data, 0o700); err != nil {
		return err
	}
	priv, _, err := app.LoadOrCreateKey(filepath.Join(data, "dev-signing.key"))
	if err != nil {
		return err
	}
	signer, err := audit.NewEd25519Signer(priv)
	if err != nil {
		return err
	}
	led, err := audit.OpenFileLedger(filepath.Join(data, "pme-ledger"), audit.Options{Signer: signer})
	if err != nil {
		return err
	}
	defer func() {
		if cerr := led.Close(); err == nil {
			err = cerr
		}
	}()
	t := time.Now().UTC()
	if _, err = led.Append(ctx, audit.Event{Time: t, Actor: actor, Kind: kind, RequestID: "pme-" + t.Format("20060102T150405.000000000Z"), Data: d}); err != nil {
		return err
	}
	_, err = led.Checkpoint(ctx)
	return err
}
