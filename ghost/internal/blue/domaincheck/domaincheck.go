// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

// Package domaincheck reviews how well an organisation's domain protects it
// (docs/ghost/BLUE-DOMAINE.md): the e-mail authentication records that stop
// others from sending mail in its name (SPF, DMARC, MTA-STS), its web
// certificate, and look-alike domains that could be used to imitate it.
//
// It only reads public data: DNS answers and the certificate the client's
// own web server presents. Look-alike domains are only resolved, never
// contacted. Resolution and TLS go through injected functions, so the
// package itself has no network access.
package domaincheck

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"sort"
	"strings"
	"time"
)

// Resolver is the DNS access the checks need (net.Resolver satisfies it).
type Resolver interface {
	LookupTXT(ctx context.Context, name string) ([]string, error)
	LookupMX(ctx context.Context, name string) ([]*net.MX, error)
	LookupHost(ctx context.Context, host string) ([]string, error)
}

// CertFetcher returns the leaf certificate a host presents on 443.
type CertFetcher func(ctx context.Context, host string) (*x509.Certificate, error)

// Level of a result.
type Level string

const (
	High   Level = "high"
	Medium Level = "medium"
	Low    Level = "low"
	Info   Level = "info"
	OK     Level = "ok"
)

// Check is one result.
type Check struct {
	ID          string `json:"id"`
	Domain      string `json:"domain"` // email, web, brand
	Level       Level  `json:"level"`  // ok when compliant
	Title       string `json:"title"`
	Observed    string `json:"observed"`
	Risk        string `json:"risk"`
	Remediation string `json:"remediation"`
}

// Report of a domain.
type Report struct {
	Format     string    `json:"format"`
	Domain     string    `json:"domain"`
	CheckedAt  time.Time `json:"checked_at"`
	Checks     []Check   `json:"checks"`
	Lookalikes []string  `json:"lookalikes_registered"`
	Tried      int       `json:"lookalikes_tried"`
	EmailOK    bool      `json:"email_ok"` // SPF and DMARC enforce
}

// ReportFormat identifies a report.
const ReportFormat = "ghost.domaincheck.v1"

// Options of a run.
type Options struct {
	Resolver      Resolver
	Cert          CertFetcher
	Now           time.Time
	MaxLookalikes int // default 150
}

func clean(d string) (string, error) {
	d = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(d), "."))
	if strings.Count(d, ".") < 1 || len(d) > 253 {
		return "", errors.New("domaincheck: a registered domain is expected (example.fr)")
	}
	for _, r := range d {
		if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' || r == '.') {
			return "", errors.New("domaincheck: use the ASCII (A-label) form of the domain")
		}
	}
	return d, nil
}

// Run checks a domain.
func Run(ctx context.Context, domain string, o Options) (Report, error) {
	d, err := clean(domain)
	if err != nil {
		return Report{}, err
	}
	if o.Resolver == nil || o.Now.IsZero() {
		return Report{}, errors.New("domaincheck: resolver and time required")
	}
	r := Report{Format: ReportFormat, Domain: d, CheckedAt: o.Now.UTC()}
	add := func(c Check) { r.Checks = append(r.Checks, c) }

	// A failed query is not an absent record: some networks block TXT and
	// MX queries. Absence is trusted only once at least one TXT or MX query
	// of this run succeeded; otherwise the e-mail checks are not assessed.
	q := &lookups{txt: map[string][]string{}, err: map[string]error{}}
	mx, mxErr := o.Resolver.LookupMX(ctx, d)
	for _, n := range []string{d, "_dmarc." + d, "_mta-sts." + d} {
		t, err := o.Resolver.LookupTXT(ctx, n)
		q.txt[n], q.err[n] = t, err
		if err == nil {
			q.works = true
		}
	}
	if mxErr == nil {
		q.works = true
	}
	if !q.works {
		add(Check{ID: "MAIL-DNS", Domain: "email", Level: Info, Title: "Contrôles de messagerie non évalués",
			Observed:    "aucune requête DNS TXT ou MX n'a abouti (" + errText(q.err[d]) + ")",
			Risk:        "SPF, DMARC et MTA-STS n'ont pas pu être vérifiés depuis ce réseau.",
			Remediation: "Relancer depuis un réseau qui autorise les requêtes DNS TXT et MX."})
		r.finishWeb(ctx, o, d)
		return r, nil
	}
	if len(mx) == 0 {
		add(Check{ID: "MAIL-MX", Domain: "email", Level: Info, Title: "Aucun serveur de messagerie déclaré (MX)",
			Observed: "pas d'enregistrement MX", Risk: "Si le domaine n'envoie aucun courriel, il doit le déclarer pour ne pas être usurpé.",
			Remediation: "Publier SPF « v=spf1 -all » et DMARC « p=reject » pour un domaine qui n'envoie pas de courriel."})
	}
	spfOK := r.spf(q.txt[d])
	dmarcOK := r.dmarc(q.txt["_dmarc."+d])
	r.EmailOK = spfOK && dmarcOK
	if txt := q.txt["_mta-sts."+d]; !hasPrefix(txt, "v=STSv1") && len(mx) > 0 {
		add(Check{ID: "MAIL-MTA-STS", Domain: "email", Level: Low, Title: "Chiffrement des courriels entrants non imposé (MTA-STS)",
			Observed: "pas d'enregistrement _mta-sts", Risk: "Les courriels reçus peuvent transiter sans chiffrement si un intermédiaire le force.",
			Remediation: "Publier une politique MTA-STS (enregistrement _mta-sts et fichier mta-sts.txt) et activer TLS-RPT."})
	}
	r.finishWeb(ctx, o, d)
	return r, nil
}

type lookups struct {
	txt   map[string][]string
	err   map[string]error
	works bool
}

func errText(err error) string {
	if err == nil {
		return "pas d'erreur"
	}
	return err.Error()
}

func (r *Report) finishWeb(ctx context.Context, o Options, d string) {
	if o.Cert != nil {
		for _, h := range []string{d, "www." + d} {
			r.cert(ctx, o, h)
		}
	}
	r.lookalike(ctx, o, d)
	sort.SliceStable(r.Checks, func(i, j int) bool { return rank(r.Checks[i].Level) < rank(r.Checks[j].Level) })
}

func rank(l Level) int {
	return map[Level]int{High: 0, Medium: 1, Low: 2, Info: 3, OK: 4}[l]
}

func hasPrefix(txt []string, p string) bool {
	for _, t := range txt {
		if strings.HasPrefix(strings.TrimSpace(t), p) {
			return true
		}
	}
	return false
}

func (r *Report) spf(txt []string) bool {
	var spf []string
	for _, t := range txt {
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(t)), "v=spf1") {
			spf = append(spf, strings.TrimSpace(t))
		}
	}
	c := Check{ID: "MAIL-SPF", Domain: "email", Title: "Liste des serveurs autorisés à envoyer (SPF)",
		Risk:        "Sans SPF strict, n'importe qui peut envoyer des courriels qui semblent venir de votre domaine.",
		Remediation: "Publier un seul enregistrement « v=spf1 … -all » listant vos services d'envoi."}
	switch {
	case len(spf) == 0:
		c.Level, c.Observed = High, "aucun enregistrement SPF"
	case len(spf) > 1:
		c.Level, c.Observed = High, fmt.Sprintf("%d enregistrements SPF (invalide : un seul autorisé)", len(spf))
	default:
		s := strings.ToLower(spf[0])
		c.Observed = spf[0]
		switch {
		case strings.HasSuffix(s, "-all"):
			c.Level = OK
		case strings.HasSuffix(s, "~all"):
			c.Level = Low
			c.Remediation = "Passer de « ~all » à « -all » une fois tous les services d'envoi listés."
		default:
			c.Level = High
		}
	}
	r.Checks = append(r.Checks, c)
	return c.Level == OK || c.Level == Low
}

func (r *Report) dmarc(txt []string) bool {
	c := Check{ID: "MAIL-DMARC", Domain: "email", Title: "Politique contre l'usurpation du domaine (DMARC)",
		Risk:        "Sans DMARC appliqué, les messageries des destinataires acceptent les faux courriels à votre nom (fraude au président, faux factures).",
		Remediation: "Publier « v=DMARC1; p=quarantine; rua=mailto:… », analyser les rapports, puis passer à « p=reject »."}
	var rec string
	for _, t := range txt {
		if strings.HasPrefix(strings.TrimSpace(t), "v=DMARC1") {
			rec = strings.TrimSpace(t)
		}
	}
	if rec == "" {
		c.Level, c.Observed = High, "aucun enregistrement DMARC"
		r.Checks = append(r.Checks, c)
		return false
	}
	c.Observed = rec
	tags := map[string]string{}
	for _, p := range strings.Split(rec, ";") {
		if k, v, ok := strings.Cut(strings.TrimSpace(p), "="); ok {
			tags[strings.ToLower(k)] = strings.ToLower(strings.TrimSpace(v))
		}
	}
	switch tags["p"] {
	case "reject":
		c.Level = OK
	case "quarantine":
		c.Level = OK
		if tags["pct"] != "" && tags["pct"] != "100" {
			c.Level = Low
		}
	default:
		c.Level = Medium
		c.Observed += " (politique « none » : surveillance seulement, aucune protection)"
	}
	if tags["rua"] == "" && c.Level == OK {
		c.Level = Low
		c.Remediation = "Ajouter « rua=mailto:… » pour recevoir les rapports et repérer les tentatives d'usurpation."
	}
	r.Checks = append(r.Checks, c)
	return c.Level == OK || c.Level == Low
}

func (r *Report) cert(ctx context.Context, o Options, host string) {
	c := Check{ID: "WEB-CERT", Domain: "web", Title: "Certificat du site " + host,
		Risk:        "Un certificat expiré ou invalide bloque l'accès au site et habitue les visiteurs à ignorer les alertes.",
		Remediation: "Automatiser le renouvellement (ACME / Let's Encrypt ou votre hébergeur) et surveiller l'échéance."}
	cert, err := o.Cert(ctx, host)
	if err != nil {
		c.Level, c.Observed = Info, "certificat non obtenu : "+err.Error()
		c.Remediation = "Vérifier que le site répond en HTTPS, ou ignorer si ce nom n'héberge pas de site."
		r.Checks = append(r.Checks, c)
		return
	}
	left := cert.NotAfter.Sub(o.Now)
	c.Observed = "expire le " + cert.NotAfter.UTC().Format("2006-01-02")
	switch {
	case cert.VerifyHostname(host) != nil:
		c.Level, c.Observed = High, "le certificat ne couvre pas "+host
	case left < 0:
		c.Level = High
		c.Observed += " (expiré)"
	case left < 14*24*time.Hour:
		c.Level = High
	case left < 30*24*time.Hour:
		c.Level = Medium
	default:
		c.Level = OK
	}
	r.Checks = append(r.Checks, c)
}
