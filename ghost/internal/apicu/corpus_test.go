// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package apicu

import (
	"net/url"
	"testing"
)

// Legitimate requests of ordinary sites: none may be blocked by the full
// default chain (false positives are what makes a WAF get switched off).
func TestNoFalsePositivesOnOrdinaryTraffic(t *testing.T) {
	b, err := Build(DefaultPolicy("a", false), NewBans(100))
	if err != nil {
		t.Fatal(err)
	}
	c := NewChain(b.Layers, b.Conf, nil)
	q := url.QueryEscape
	reqs := []*Exchange{
		xreq("GET", "/", ""),
		xreq("GET", "/fr/produits/chaussures-de-randonnee?taille=42&couleur=bleu&page=3", ""),
		xreq("GET", "/recherche?q="+q("l'été à Paris : 20 % de remise"), ""),
		xreq("GET", "/blog/2026/11/securite-des-pme", ""),
		xreq("GET", "/api/v1/articles?fields=id,title&sort=-date&limit=20", ""),
		xreq("GET", "/images/logo.png?v=2", ""),
		xreq("POST", "/panier/ajouter", "produit=1234&quantite=2"),
		xreq("POST", "/contact", "nom="+q("Élodie O'Connor")+"&message="+q("Bonjour, pouvez-vous me rappeler au 06 12 34 56 78 ? Merci d'avance.")),
		xreq("POST", "/connexion", "username=alice&password="+q("C0rrect-Horse_Battery!")),
		xreq("POST", "/commande", "adresse="+q("12, rue de la Paix")+"&cp=75002&ville=Paris&livraison=standard"),
		xreq("GET", "/telechargement/facture-2026-11.pdf", ""),
		xreq("GET", "/fr/aide/comment-select-une-taille", ""),
	}
	for _, x := range reqs {
		if d, ok := c.Request(x); !ok {
			t.Errorf("legitimate %s %s blocked by %s (%s)", x.Req.Method, x.Req.URL, d.Layer, d.Rule)
		}
	}
}

func BenchmarkChainLegitimateRequest(bm *testing.B) {
	b, err := Build(DefaultPolicy("a", false), NewBans(100))
	if err != nil {
		bm.Fatal(err)
	}
	c := NewChain(b.Layers, b.Conf, nil)
	bm.ResetTimer()
	for i := 0; i < bm.N; i++ {
		x := xreq("GET", "/fr/produits/chaussures?taille=42&page=3", "")
		x.Client = x.Client.Next() // distinct clients: no rate limit
		c.Request(x)
	}
}
