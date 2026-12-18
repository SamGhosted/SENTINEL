// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

// Package quantum rates how ready an organization is for quantum
// computers (P9, axis B): a score per asset and per organization with the
// factors behind it, the "harvest now, decrypt later" exposure, a dated
// urgency per asset (Mosca: data lifetime + migration time against the
// arrival of a cryptographically relevant quantum computer), and the
// regressions between two assessments.
//
// It only reads what the inventory engines observed (cbom for TLS and
// certificates, sshaudit for SSH); nothing is probed here.
package quantum

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/engines/cbom"
	"github.com/SamGhosted/SENTINEL/ghost/internal/engines/sshaudit"
)

// Kind of observation.
const (
	KindTLS  = "tls"
	KindSSH  = "ssh"
	KindCert = "certificate"
	// KindVPN is a key exchange outside TLS and SSH (IKEv2, WireGuard,
	// OpenVPN); KindSignature a signature outside X.509 (JWT, SAML,
	// S/MIME, code signing, DNSSEC). P9 B4.
	KindVPN       = "vpn"
	KindSignature = "signature"
)

// Observation is one cryptographic fact about an asset.
type Observation struct {
	Asset  string `json:"asset"`
	Kind   string `json:"kind"`
	Detail string `json:"detail"`
	// HybridKEX: the key exchange can be post-quantum hybrid (ML-KEM,
	// sntrup); for a certificate, the signature is post-quantum.
	HybridKEX bool `json:"hybrid"`
	// HybridOnly: no classical fallback was observed (strongest).
	HybridOnly bool `json:"hybrid_only,omitempty"`
	TLS13      bool `json:"tls13,omitempty"`
	// Weak: a classical algorithm already weak today (RSA < 2048, TLS < 1.2,
	// SHA-1), urgent whatever the quantum timeline.
	Weak     bool      `json:"weak,omitempty"`
	NotAfter time.Time `json:"not_after,omitempty"`
}

// Data says how long what an asset protects must stay confidential.
type Data struct {
	LifetimeYears int  `json:"lifetime_years"`
	Sensitive     bool `json:"sensitive"`
}

// Horizon is a scenario for the arrival of a cryptographically relevant
// quantum computer.
type Horizon struct {
	Name string `json:"name"`
	Year int    `json:"year"`
}

// Horizons used by default: pessimistic, median of public estimates,
// regulatory deadline (NIST IR 8547 deprecates classical public-key
// cryptography in 2030 and disallows it in 2035).
var Horizons = []Horizon{{"pessimiste", 2030}, {"médian", 2033}, {"échéance réglementaire", 2035}}

// Factor explains a part of a score.
type Factor struct {
	Name   string `json:"name"`
	Points int    `json:"points"` // contribution, out of the factor's maximum
	Max    int    `json:"max"`
	Detail string `json:"detail"`
}

// AssetScore is the readiness of one asset.
type AssetScore struct {
	Asset   string   `json:"asset"`
	Score   int      `json:"score"` // 0 (not ready) … 100 (post-quantum)
	Factors []Factor `json:"factors"`
	// Harvest: traffic recorded today can be decrypted while still
	// sensitive.
	Harvest bool `json:"harvest_now_decrypt_later"`
	// MigrateBy is the latest year to start the migration under each
	// horizon (horizon - data lifetime - migration years); a year already
	// past means late.
	MigrateBy map[string]int `json:"migrate_by"`
	Late      bool           `json:"late"` // late even under the regulatory horizon
	Priority  string         `json:"priority"`
	Actions   []string       `json:"actions"`
}

// Assessment is the readiness of an organization.
type Assessment struct {
	Org            string       `json:"org"`
	At             time.Time    `json:"at"`
	Score          int          `json:"score"`
	Assets         []AssetScore `json:"assets"`
	HarvestExposed int          `json:"harvest_exposed"`
	Late           int          `json:"late"`
	MigrationYears int          `json:"migration_years"`
}

// FromCBOM converts cbom endpoints into observations.
func FromCBOM(eps []cbom.Endpoint) []Observation {
	var out []Observation
	for _, ep := range eps {
		if !ep.Reachable {
			continue
		}
		a := ep.Target
		tls13, weakProto := false, false
		for _, p := range ep.Protocols {
			if p.Accepted && p.Version == "TLS 1.3" {
				tls13 = true
			}
			if p.Accepted && (p.Version == "TLS 1.0" || p.Version == "TLS 1.1") {
				weakProto = true
			}
		}
		if ep.Source != cbom.SourcePublished {
			out = append(out, Observation{Asset: a, Kind: KindTLS, HybridKEX: ep.PQHybrid, TLS13: tls13, Weak: weakProto,
				HybridOnly: ep.PQHybrid && isHybridGroup(ep.DefaultGroup),
				Detail:     fmt.Sprintf("échange de clés %s", or(ep.DefaultGroup, "inconnu"))})
		}
		for _, c := range ep.Chain {
			if c.Role != "leaf" {
				continue
			}
			na, _ := time.Parse(time.RFC3339, c.NotAfter)
			pq := isPQSignature(c.SignatureAlgorithm) || isPQSignature(c.PublicKeyAlgorithm)
			weak := (c.PublicKeyAlgorithm == "RSA" && c.KeyBits > 0 && c.KeyBits < 2048) || strings.Contains(strings.ToUpper(c.SignatureAlgorithm), "SHA1")
			out = append(out, Observation{Asset: a, Kind: KindCert, HybridKEX: pq, Weak: weak, NotAfter: na,
				Detail: fmt.Sprintf("certificat %s %d bits, signé %s", c.PublicKeyAlgorithm, c.KeyBits, c.SignatureAlgorithm)})
		}
	}
	return out
}

// FromSSH converts sshaudit hosts into observations.
func FromSSH(hosts []sshaudit.Host) []Observation {
	var out []Observation
	for _, h := range hosts {
		for _, s := range h.Services {
			if !s.KexInitRead {
				continue
			}
			pq, classical := false, false
			for _, k := range s.KexAlgorithms {
				if isPQKex(k) {
					pq = true
				} else if !strings.HasPrefix(k, "ext-info") && !strings.HasPrefix(k, "kex-strict") {
					classical = true
				}
			}
			out = append(out, Observation{Asset: h.Address, Kind: KindSSH, HybridKEX: pq, HybridOnly: pq && !classical,
				Detail: fmt.Sprintf("SSH port %d : %s", s.Port, strings.Join(s.KexAlgorithms, ", "))})
		}
	}
	return out
}

func isHybridGroup(g string) bool {
	return strings.Contains(strings.ToUpper(g), "MLKEM")
}

func isPQKex(k string) bool {
	return strings.HasPrefix(k, "mlkem") || strings.HasPrefix(k, "sntrup")
}

func isPQSignature(a string) bool {
	u := strings.ToUpper(a)
	return strings.Contains(u, "ML-DSA") || strings.Contains(u, "MLDSA") || strings.Contains(u, "SLH-DSA")
}

func or(s, d string) string {
	if s == "" {
		return d
	}
	return s
}

// Config of an assessment.
type Config struct {
	Org            string
	Now            time.Time
	MigrationYears int             // estimated migration time (default 3)
	Data           map[string]Data // per asset; default: 5 years, not sensitive
	DefaultData    Data
	Horizons       []Horizon
}

// Assess scores observations grouped by asset.
func Assess(c Config, obs []Observation) Assessment {
	if c.MigrationYears <= 0 {
		c.MigrationYears = 3
	}
	if c.DefaultData.LifetimeYears <= 0 {
		c.DefaultData.LifetimeYears = 5
	}
	if len(c.Horizons) == 0 {
		c.Horizons = Horizons
	}
	by := map[string][]Observation{}
	for _, o := range obs {
		by[o.Asset] = append(by[o.Asset], o)
	}
	as := Assessment{Org: c.Org, At: c.Now.UTC(), MigrationYears: c.MigrationYears}
	sum := 0
	for asset, os := range by {
		d, ok := c.Data[asset]
		if !ok {
			d = c.DefaultData
		}
		s := scoreAsset(asset, os, d, c)
		as.Assets = append(as.Assets, s)
		sum += s.Score
		if s.Harvest {
			as.HarvestExposed++
		}
		if s.Late {
			as.Late++
		}
	}
	sort.Slice(as.Assets, func(i, j int) bool {
		if as.Assets[i].Priority != as.Assets[j].Priority {
			return as.Assets[i].Priority < as.Assets[j].Priority
		}
		return as.Assets[i].Asset < as.Assets[j].Asset
	})
	if len(as.Assets) > 0 {
		as.Score = sum / len(as.Assets)
	}
	return as
}

func scoreAsset(asset string, os []Observation, d Data, c Config) AssetScore {
	kexMax, kexPts, kexSeen := 50, 0, false
	authMax, authPts, authSeen := 30, 0, false
	hygMax, hygPts := 20, 20
	var details []string
	classicalKex, kexAny := false, false
	for _, o := range os {
		switch o.Kind {
		case KindTLS, KindSSH, KindVPN:
			kexSeen = true
			p := 0
			if o.HybridKEX {
				p = 40
				if o.HybridOnly {
					p = 50
				}
			} else {
				classicalKex = true
			}
			if first := !kexAny; first || p < kexPts {
				kexPts = p // the weakest exchange of the asset counts
			}
			kexAny = true
			if o.Kind == KindTLS && !o.TLS13 {
				hygPts -= 10
				details = append(details, "TLS 1.3 absent")
			}
		case KindCert, KindSignature:
			authSeen = true
			p := 10 // classical signature: forgeable later, not retroactively
			if o.HybridKEX {
				p = 30
			}
			if authPts == 0 || p < authPts {
				authPts = p
			}
		}
		if o.Weak {
			hygPts = 0
			details = append(details, "algorithme déjà faible aujourd'hui : "+o.Detail)
		}
	}
	if !authSeen {
		authPts = authMax / 2
	}
	if !kexSeen {
		kexPts = kexMax / 2
	}
	if hygPts < 0 {
		hygPts = 0
	}
	s := AssetScore{Asset: asset, MigrateBy: map[string]int{}}
	s.Factors = []Factor{
		{Name: "échange de clés", Points: kexPts, Max: kexMax, Detail: kexDetail(kexSeen, kexPts)},
		{Name: "authentification", Points: authPts, Max: authMax, Detail: authDetail(authSeen, authPts)},
		{Name: "hygiène actuelle", Points: hygPts, Max: hygMax, Detail: strings.Join(details, " ; ")},
	}
	s.Score = kexPts + authPts + hygPts
	year := c.Now.Year()
	for _, h := range c.Horizons {
		by := h.Year - d.LifetimeYears - c.MigrationYears
		s.MigrateBy[h.Name] = by
	}
	reg := c.Horizons[len(c.Horizons)-1].Year
	s.Harvest = classicalKex && year+d.LifetimeYears >= c.Horizons[0].Year
	s.Late = classicalKex && reg-d.LifetimeYears-c.MigrationYears < year
	switch {
	case hygPts == 0:
		s.Priority = "P1"
	case s.Harvest && (d.Sensitive || s.Late):
		s.Priority = "P1"
	case s.Harvest:
		s.Priority = "P2"
	case s.Score < 80:
		s.Priority = "P3"
	default:
		s.Priority = "P4"
	}
	if classicalKex {
		s.Actions = append(s.Actions, "Activer l'échange de clés hybride (TLS 1.3 avec X25519MLKEM768, SSH avec mlkem768x25519-sha256) ; garder le classique en repli pendant la transition.")
	}
	if authSeen && authPts < authMax {
		s.Actions = append(s.Actions, "Préparer des certificats ML-DSA (FIPS 204) et l'agilité des signatures ; commencer par les racines à longue durée de vie.")
	}
	if hygPts < hygMax {
		s.Actions = append(s.Actions, "Corriger d'abord les faiblesses classiques (TLS 1.3, RSA ≥ 3072, pas de SHA-1) : elles sont exploitables dès aujourd'hui.")
	}
	return s
}

func kexDetail(seen bool, p int) string {
	switch {
	case !seen:
		return "non observé"
	case p == 50:
		return "hybride post-quantique seul"
	case p == 40:
		return "hybride post-quantique proposé, classique encore accepté"
	default:
		return "classique seulement : exposé à « récolter maintenant, déchiffrer plus tard »"
	}
}

func authDetail(seen bool, p int) string {
	switch {
	case !seen:
		return "non observé"
	case p == 30:
		return "signature post-quantique"
	default:
		return "signature classique (RSA ou courbes elliptiques)"
	}
}

// Regression is an asset that went backwards between two assessments.
type Regression struct {
	Asset       string `json:"asset"`
	Before, Now int    `json:"-"`
	Detail      string `json:"detail"`
}

// Regressions compares two assessments: an asset whose score dropped, or
// that lost its hybrid key exchange (a return to classical), is reported.
func Regressions(prev, cur Assessment) []Regression {
	old := map[string]AssetScore{}
	for _, a := range prev.Assets {
		old[a.Asset] = a
	}
	var out []Regression
	for _, a := range cur.Assets {
		p, ok := old[a.Asset]
		if !ok {
			continue
		}
		lostHybrid := p.Factors[0].Points >= 40 && a.Factors[0].Points < 40
		if lostHybrid || a.Score < p.Score {
			d := fmt.Sprintf("score %d → %d", p.Score, a.Score)
			if lostHybrid {
				d = "retour à un échange de clés classique ; " + d
			}
			out = append(out, Regression{Asset: a.Asset, Before: p.Score, Now: a.Score, Detail: d})
		}
	}
	return out
}
