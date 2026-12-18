// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package domaincheck

import (
	"context"
	"sort"
	"strings"
)

var homoglyphs = map[rune][]string{'o': {"0"}, '0': {"o"}, 'l': {"1", "i"}, 'i': {"1", "l"}, '1': {"l"}, 'e': {"3"}, 'a': {"4"}, 's': {"5"}, 'm': {"rn"}, 'w': {"vv"}}

var tlds = []string{"com", "fr", "net", "org", "eu", "info", "co", "shop", "online", "site", "be", "ch", "de"}

// Variants returns look-alike names of domain: missing, doubled, swapped
// or look-alike letters, hyphens, and other extensions. Sorted, unique,
// without the domain itself.
func Variants(domain string) []string {
	i := strings.IndexByte(domain, '.')
	if i <= 0 {
		return nil
	}
	label, suffix := domain[:i], domain[i+1:]
	set := map[string]bool{}
	put := func(l, s string) {
		if l != "" && !strings.HasPrefix(l, "-") && !strings.HasSuffix(l, "-") {
			set[l+"."+s] = true
		}
	}
	rs := []rune(label)
	for k := range rs {
		put(string(rs[:k])+string(rs[k+1:]), suffix) // omission
		put(string(rs[:k+1])+string(rs[k:]), suffix) // doubling
		if k+1 < len(rs) {                           // transposition
			t := append([]rune{}, rs...)
			t[k], t[k+1] = t[k+1], t[k]
			put(string(t), suffix)
		}
		for _, h := range homoglyphs[rs[k]] { // look-alike letters
			put(string(rs[:k])+h+string(rs[k+1:]), suffix)
		}
		if k > 0 { // hyphen
			put(string(rs[:k])+"-"+string(rs[k:]), suffix)
		}
	}
	for _, t := range tlds {
		put(label, t)
	}
	put(label+"-secure", suffix)
	put(label+"-login", suffix)
	put("my"+label, suffix)
	delete(set, domain)
	out := make([]string, 0, len(set))
	for d := range set {
		out = append(out, d)
	}
	sort.Strings(out)
	return out
}

func (r *Report) lookalike(ctx context.Context, o Options, d string) {
	max := o.MaxLookalikes
	if max <= 0 {
		max = 150
	}
	vs := Variants(d)
	if len(vs) > max {
		vs = vs[:max]
	}
	for _, v := range vs {
		if ctx.Err() != nil {
			break
		}
		r.Tried++
		if addrs, err := o.Resolver.LookupHost(ctx, v); err == nil && len(addrs) > 0 {
			r.Lookalikes = append(r.Lookalikes, v)
		}
	}
	c := Check{ID: "BRAND-LOOKALIKE", Domain: "brand", Title: "Domaines ressemblants enregistrés",
		Risk:        "Un domaine ressemblant peut servir à imiter votre entreprise (faux site, faux courriels, faux virements).",
		Remediation: "Examiner chaque domaine : s'il n'est pas à vous et imite votre marque, signaler l'abus au registraire, envisager une procédure, et prévenir vos clients."}
	switch {
	case len(r.Lookalikes) == 0:
		c.Level, c.Observed = OK, "aucun des domaines essayés n'est enregistré"
	default:
		c.Level, c.Observed = Low, strings.Join(r.Lookalikes, ", ")+" (enregistré(s) : à examiner, ce n'est pas forcément malveillant ; certains peuvent vous appartenir)"
	}
	r.Checks = append(r.Checks, c)
}
