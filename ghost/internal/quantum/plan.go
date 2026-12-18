// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package quantum

import (
	"fmt"
	"sort"
	"strings"
)

// Wave is one stage of the migration plan (P9 B6).
type Wave struct {
	Name   string     `json:"name"`
	Why    string     `json:"why"`
	Assets []PlanItem `json:"assets"`
}

// PlanItem is one asset in a wave, with its steps in dependency order.
type PlanItem struct {
	Asset    string   `json:"asset"`
	Priority string   `json:"priority"`
	StartBy  int      `json:"start_by"` // under the regulatory horizon
	Steps    []string `json:"steps"`
}

// Plan is the recommended migration order of an organization.
type Plan struct {
	Org   string   `json:"org"`
	Waves []Wave   `json:"waves"`
	Notes []string `json:"notes"`
}

// MigrationPlan orders the assets of a by urgency, in three waves, the
// order recommended by ANSSI (hybrid first, classical weaknesses fixed
// at once) and NIST IR 8547 (key exchange before signatures, since
// recorded traffic is exposed now while signatures can be forged only
// once a quantum computer exists).
func MigrationPlan(a Assessment) Plan {
	reg := Horizons[len(Horizons)-1].Name
	waves := []Wave{
		{Name: "1. Immédiat", Why: "faiblesses classiques exploitables dès aujourd'hui, ou trafic exposé à « récolter maintenant, déchiffrer plus tard » sur des données sensibles"},
		{Name: "2. Prochain cycle", Why: "échange de clés classique sur des données qui restent confidentielles au-delà de l'horizon pessimiste"},
		{Name: "3. Planifié", Why: "signatures et certificats, à migrer avant l'échéance réglementaire"},
	}
	for _, s := range a.Assets {
		if len(s.Actions) == 0 {
			continue
		}
		it := PlanItem{Asset: s.Asset, Priority: s.Priority, StartBy: s.MigrateBy[reg], Steps: orderSteps(s.Actions)}
		switch s.Priority {
		case "P1":
			waves[0].Assets = append(waves[0].Assets, it)
		case "P2":
			waves[1].Assets = append(waves[1].Assets, it)
		default:
			waves[2].Assets = append(waves[2].Assets, it)
		}
	}
	for i := range waves {
		sort.SliceStable(waves[i].Assets, func(x, y int) bool {
			p, q := waves[i].Assets[x], waves[i].Assets[y]
			if p.StartBy != q.StartBy {
				return p.StartBy < q.StartBy
			}
			return p.Asset < q.Asset
		})
	}
	p := Plan{Org: a.Org}
	for _, w := range waves {
		if len(w.Assets) > 0 {
			p.Waves = append(p.Waves, w)
		}
	}
	p.Notes = []string{
		"Dépendances : l'inventaire cryptographique (CBOM) précède tout ; l'échange de clés hybride ne dépend que des bibliothèques ; les certificats ML-DSA demandent d'abord une autorité capable de les émettre et des clients qui les acceptent.",
		"Fournisseurs à relancer : tout équipement ou service qui ne propose pas X25519MLKEM768 (TLS) ou mlkem768x25519-sha256 (SSH) ; demander leur feuille de route post-quantique par écrit.",
		fmt.Sprintf("Durée de migration retenue : %d an(s) ; un actif dont l'année de départ est passée est en retard.", a.MigrationYears),
	}
	return p
}

// orderSteps puts classical hygiene first, then key exchange, then
// signatures (the dependency order above).
func orderSteps(actions []string) []string {
	rank := func(s string) int {
		switch {
		case contains(s, "faiblesses classiques"):
			return 0
		case contains(s, "échange de clés"):
			return 1
		}
		return 2
	}
	out := append([]string(nil), actions...)
	sort.SliceStable(out, func(i, j int) bool { return rank(out[i]) < rank(out[j]) })
	return out
}

func contains(s, sub string) bool { return strings.Contains(s, sub) }
