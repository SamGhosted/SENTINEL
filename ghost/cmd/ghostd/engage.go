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
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
	"github.com/SamGhosted/SENTINEL/ghost/internal/netmap"
	"github.com/SamGhosted/SENTINEL/ghost/internal/ownership"
	"github.com/SamGhosted/SENTINEL/ghost/internal/threatintel"
)

// Engagement is the client's evaluation of their own website, from the
// declaration to the report (ghostd engage, docs/ghost/PARCOURS-CLIENT.md).
type Engagement struct {
	Format   string    `json:"format"`
	Domain   string    `json:"domain"`
	Operator string    `json:"operator"`
	Token    string    `json:"token"`
	Created  time.Time `json:"created"`
	// Proof is filled by "engage verify" once the token was found.
	Proof *model.OwnershipProof `json:"proof,omitempty"`
}

// EngagementFormat identifies an engagement file.
const EngagementFormat = "ghost.engagement.v1"

// engagePorts are the only ports an engagement reaches: the website itself.
// A proof of ownership of a domain proves control of what answers for that
// name on the web, not of every service of a (possibly shared) server.
var engagePorts = []int{80, 443}

func cmdEngage(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	usage := "usage: ghostd engage init -domain DOMAIN -operator NAME -out FILE | show -in FILE | verify -in FILE [-method dns|wellknown] | run -in FILE [-out REPORT.md] [-pack PACK.json -trust TRUST.json]"
	if len(args) == 0 {
		fmt.Fprintln(stderr, usage)
		return exitUsage
	}
	switch args[0] {
	case "init":
		return engageInit(args[1:], stdout, stderr)
	case "show":
		return engageShow(args[1:], stdout, stderr)
	case "verify":
		return engageVerify(ctx, args[1:], stdout, stderr)
	case "run":
		return engageRun(ctx, args[1:], stdout, stderr)
	}
	fmt.Fprintln(stderr, usage)
	return exitUsage
}

func readEngagement(path string) (Engagement, error) {
	raw, err := os.ReadFile(path) // #nosec G304 -- file named by the operator on the command line or in the configuration
	if err != nil {
		return Engagement{}, err
	}
	var e Engagement
	if err := json.Unmarshal(raw, &e); err != nil || e.Format != EngagementFormat || e.Domain == "" || e.Token == "" {
		return Engagement{}, errors.New("not an engagement file (ghostd engage init)")
	}
	return e, nil
}

func writeEngagement(path string, e Engagement) error {
	b, _ := json.MarshalIndent(e, "", "  ")
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, append(b, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func engageInit(args []string, stdout, stderr io.Writer) int {
	fs := newFlags("engage init", stderr)
	domain := fs.String("domain", "", "your website's domain (e.g. boutique.example)")
	operator := fs.String("operator", "", "your name: you declare you own this domain or are authorized by its owner")
	out := fs.String("out", "", "engagement `file` to create")
	if fs.Parse(args) != nil || *domain == "" || *operator == "" || *out == "" {
		fs.Usage()
		return exitUsage
	}
	d := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(*domain)), ".")
	if ip, err := netip.ParseAddr(d); err == nil || strings.ContainsAny(d, "/:@ ") || !strings.Contains(d, ".") || ip.IsValid() {
		return fail(stderr, errors.New("give a domain name (boutique.example), not an address or a URL"))
	}
	tok, err := ownership.NewToken()
	if err != nil {
		return fail(stderr, err)
	}
	e := Engagement{Format: EngagementFormat, Domain: d, Operator: oneLineFR(*operator), Token: tok, Created: time.Now().UTC()}
	if _, err := os.Stat(*out); err == nil {
		return fail(stderr, fmt.Errorf("%s exists: one engagement per file", *out))
	}
	if err := writeEngagement(*out, e); err != nil {
		return fail(stderr, err)
	}
	engageInstructions(stdout, e, filepath.Base(*out))
	return exitOK
}

// engageInstructions prints how to publish the proof of ownership.
func engageInstructions(stdout io.Writer, e Engagement, file string) {
	d, tok := e.Domain, e.Token
	fmt.Fprintf(stdout, `GHOST — évaluation de %s

Avant toute vérification, prouvez que ce site est à vous. Choisissez UNE méthode :

  1. Enregistrement DNS (chez votre registraire ou hébergeur, zone DNS) :
       type  TXT
       nom   %s%s
       valeur %s%s

  2. Fichier sur le site :
       https://%s%s
       contenu (une ligne) : %s%s

Puis lancez :  ghostd engage verify -in %s
Le jeton est personnel : ne le réutilisez pas pour un autre site.
`, d, ownership.DNSRecordPrefix, d, ownership.TokenPrefix, tok, d, ownership.WellKnownPath, ownership.TokenPrefix, tok, file)
}

func engageShow(args []string, stdout, stderr io.Writer) int {
	fs := newFlags("engage show", stderr)
	in := fs.String("in", "", "engagement `file`")
	if fs.Parse(args) != nil || *in == "" {
		return exitUsage
	}
	e, err := readEngagement(*in)
	if err != nil {
		return fail(stderr, err)
	}
	engageInstructions(stdout, e, filepath.Base(*in))
	if e.Proof != nil && e.Proof.ValidAt(time.Now().UTC()) {
		fmt.Fprintf(stdout, "\nPreuve déjà vérifiée (%s), valable jusqu'au %s.\n", e.Proof.Method, e.Proof.ExpiresAt.Format("2006-01-02 15:04 UTC"))
	}
	return exitOK
}

func engageVerify(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := newFlags("engage verify", stderr)
	in := fs.String("in", "", "engagement `file`")
	method := fs.String("method", "auto", "dns, wellknown or auto (DNS first, then the file)")
	if fs.Parse(args) != nil || *in == "" {
		return exitUsage
	}
	e, err := readEngagement(*in)
	if err != nil {
		return fail(stderr, err)
	}
	asset := model.Asset{ID: "a-site", OrgID: "client", Kind: model.AssetDomain, Identifier: e.Domain}
	var proof model.OwnershipProof
	var verr error
	tryDNS := *method == "dns" || *method == "auto"
	tryWK := *method == "wellknown" || *method == "auto"
	if tryDNS {
		proof, verr = (&ownership.DNSVerifier{Resolver: net.DefaultResolver}).Verify(ctx, asset, e.Token)
	}
	if (!tryDNS || verr != nil) && tryWK {
		wa := model.Asset{ID: "a-site", OrgID: "client", Kind: model.AssetWebsite, Identifier: e.Domain}
		proof, verr = (&ownership.WellKnownVerifier{}).Verify(ctx, wa, e.Token)
	}
	if verr != nil || !proof.Valid {
		fmt.Fprintf(stdout, "Preuve NON trouvée pour %s. Vérifiez l'enregistrement TXT %s%s ou le fichier https://%s%s (la propagation DNS peut prendre jusqu'à une heure), puis relancez.\n",
			e.Domain, ownership.DNSRecordPrefix, e.Domain, e.Domain, ownership.WellKnownPath)
		if verr != nil {
			fmt.Fprintf(stderr, "detail: %v\n", verr)
		}
		return 1
	}
	e.Proof = &proof
	if err := writeEngagement(*in, e); err != nil {
		return fail(stderr, err)
	}
	fmt.Fprintf(stdout, "Preuve de possession vérifiée pour %s (%s), valable jusqu'au %s.\nLancez :  ghostd engage run -in %s\n",
		e.Domain, proof.Method, proof.ExpiresAt.Format("2006-01-02 15:04 UTC"), filepath.Base(*in))
	return exitOK
}

// engageTargets resolves the domain to the public addresses of its website.
var engageTargets = func(ctx context.Context, domain string) ([]netip.Prefix, error) {
	addrs, err := net.DefaultResolver.LookupNetIP(ctx, "ip", domain)
	if err != nil {
		return nil, fmt.Errorf("resolving %s: %w", domain, err)
	}
	var out []netip.Prefix
	seen := map[netip.Addr]bool{}
	for _, a := range addrs {
		a = a.Unmap()
		if seen[a] || !a.IsGlobalUnicast() || a.IsPrivate() {
			continue
		}
		seen[a] = true
		out = append(out, netip.PrefixFrom(a, a.BitLen()))
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("%s has no public address (for a site on your local network, use ghostd assess)", domain)
	}
	if len(out) > 16 {
		out = out[:16]
	}
	return out, nil
}

func engageRun(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := newFlags("engage run", stderr)
	in := fs.String("in", "", "engagement `file`, verified (ghostd engage verify)")
	out := fs.String("out", "", "write the full report (Markdown) to this `file`")
	jsonOut := fs.String("json", "", "also write the report as JSON (ghostd assess -format json) to this `file`")
	data := fs.String("data", envOr("GHOST_DATA_DIR", ".ghost-dev"), "data directory for the journal of this evaluation")
	packPath := fs.String("pack", "", "threat intelligence pack (optional): known weaknesses of the versions seen")
	trustPath := fs.String("trust", "", "trust file of the pack")
	isol := fs.String("engine-isolation", "auto", "engine isolation: auto, required, degraded or off")
	if fs.Parse(args) != nil || *in == "" {
		return exitUsage
	}
	e, err := readEngagement(*in)
	if err != nil {
		return fail(stderr, err)
	}
	now := time.Now().UTC()
	if e.Proof == nil || !e.Proof.ValidAt(now) {
		return fail(stderr, errors.New("no valid proof of ownership: run ghostd engage verify first (a proof expires; verify again if needed)"))
	}
	targets, err := engageTargets(ctx, e.Domain)
	if err != nil {
		return fail(stderr, err)
	}
	iso, err := assessIsolation(*isol, stderr)
	if err != nil {
		return fail(stderr, err)
	}
	if err := os.MkdirAll(*data, 0o700); err != nil {
		return fail(stderr, err)
	}
	res, rep, err := runAssess(ctx, assessRunOptions{
		DataDir: *data, Operator: e.Operator, Chunks: targets, Ports: engagePorts, Isolation: iso, Now: now, Proof: e.Proof,
		Note: func(f string, a ...any) { fmt.Fprintf(stderr, "note: "+f+"\n", a...) },
	})
	if err != nil {
		return fail(stderr, err)
	}
	summary := assessSummary(res, e.Operator, now, orNone(*out))
	summary = strings.Replace(summary, "GHOST — bilan de ton réseau", "GHOST — bilan du site "+e.Domain, 1)
	fmt.Fprint(stdout, summary)
	if *packPath != "" {
		t, err := readTrust(*trustPath)
		if err != nil {
			return fail(stderr, err)
		}
		p, err := readPack(*packPath, t)
		if err != nil {
			return fail(stderr, err)
		}
		m := netmap.Map{Format: netmap.ReportFormat, Engine: netmap.Name, GeneratedAt: now.Format(time.RFC3339), Devices: res.Devices}
		inv, _ := m.Marshal()
		ir, err := threatintel.Match(*p, inv, nil, nil, now)
		if err != nil {
			return fail(stderr, err)
		}
		fmt.Fprint(stdout, "\n"+intelText(ir))
	}
	rep.Scope = fmt.Sprintf("website %s (%s, proof %s verified %s); ports %v; read-only, up to L2",
		e.Domain, joinPrefixes(targets), e.Proof.Method, e.Proof.VerifiedAt.Format(time.RFC3339), engagePorts)
	rep.Title = "GHOST — évaluation du site " + e.Domain
	if *jsonOut != "" {
		b, err := rep.Marshal()
		if err != nil {
			return fail(stderr, err)
		}
		if err := os.WriteFile(*jsonOut, b, 0o600); err != nil {
			return fail(stderr, err)
		}
	}
	if *out != "" {
		if err := os.WriteFile(*out, []byte(rep.RenderMarkdown()), 0o600); err != nil {
			return fail(stderr, err)
		}
	}
	return exitOK
}

func joinPrefixes(ps []netip.Prefix) string {
	s := make([]string, len(ps))
	for i, p := range ps {
		s[i] = p.Addr().String()
	}
	return strings.Join(s, ", ")
}
