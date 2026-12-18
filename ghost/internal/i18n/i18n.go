// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

// Package i18n translates what GHOST shows (evolution E19): French by
// default, then English, German, Spanish and Italian. Catalogs are keyed
// by the French source text (as gettext does with its msgid): the code
// keeps writing French, and a test checks that every text shown has its
// translations, so nothing displayed stays hard-coded in one language.
//
// It also gives, per country, the authorities the NIS2 and GDPR texts name
// (the national transpositions of NIS2).
package i18n

import (
	"embed"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"sync"
)

// Languages, French first (the default).
var Languages = []string{"fr", "en", "de", "es", "it"}

// Default is the source language.
const Default = "fr"

//go:embed catalogs/*.json
var files embed.FS

var (
	once     sync.Once
	catalogs map[string]map[string]string
	loadErr  error
)

func load() {
	catalogs = map[string]map[string]string{}
	for _, l := range Languages[1:] {
		raw, err := files.ReadFile("catalogs/" + l + ".json")
		if err != nil {
			loadErr = fmt.Errorf("i18n: catalog %s: %w", l, err)
			return
		}
		m := map[string]string{}
		if err := json.Unmarshal(raw, &m); err != nil {
			loadErr = fmt.Errorf("i18n: catalog %s: %w", l, err)
			return
		}
		catalogs[l] = m
	}
}

// Catalog returns the translations of a language (nil for French).
func Catalog(lang string) map[string]string {
	once.Do(load)
	return catalogs[lang]
}

// LoadError reports a damaged embedded catalog (checked by the tests).
func LoadError() error { once.Do(load); return loadErr }

// T translates a French text; an unknown language or text stays French.
func T(lang, fr string) string {
	if lang == Default || lang == "" {
		return fr
	}
	if t, ok := Catalog(lang)[fr]; ok && t != "" {
		return t
	}
	return fr
}

// Supported reports whether a language is offered.
func Supported(lang string) bool {
	for _, l := range Languages {
		if l == lang {
			return true
		}
	}
	return false
}

// FromAcceptLanguage picks the first supported language of an HTTP
// Accept-Language header (French when none).
func FromAcceptLanguage(h string) string {
	type cand struct {
		lang string
		q    float64
		i    int
	}
	var cs []cand
	for i, part := range strings.Split(h, ",") {
		tag, params, _ := strings.Cut(strings.TrimSpace(part), ";")
		q := 1.0
		if v, ok := strings.CutPrefix(strings.TrimSpace(params), "q="); ok {
			_, _ = fmt.Sscan(v, &q)
		}
		base := strings.ToLower(strings.SplitN(tag, "-", 2)[0])
		if Supported(base) && q > 0 {
			cs = append(cs, cand{base, q, i})
		}
	}
	sort.SliceStable(cs, func(a, b int) bool { return cs[a].q > cs[b].q })
	if len(cs) == 0 {
		return Default
	}
	return cs[0].lang
}

// Authorities are the bodies a country's texts name.
type Authorities struct {
	Country  string `json:"country"`
	NIS2     string `json:"nis2_authority"` // competent authority / single point of contact
	CSIRT    string `json:"csirt"`          // where incidents are reported
	DPA      string `json:"dpa"`            // data protection authority (GDPR art. 33)
	Law      string `json:"nis2_law"`       // the national transposition
	Language string `json:"language"`
}

var authorities = map[string]Authorities{
	"FR": {"FR", "ANSSI", "CERT-FR (ANSSI)", "CNIL", "loi relative à la résilience des infrastructures critiques et au renforcement de la cybersécurité", "fr"},
	"DE": {"DE", "Bundesamt für Sicherheit in der Informationstechnik (BSI)", "CERT-Bund (BSI)", "Landesdatenschutzbehörde / BfDI", "NIS2UmsuCG (NIS-2-Umsetzungs- und Cybersicherheitsstärkungsgesetz)", "de"},
	"ES": {"ES", "Centro Criptológico Nacional / INCIBE", "INCIBE-CERT / CCN-CERT", "Agencia Española de Protección de Datos (AEPD)", "transposición de la Directiva NIS2 (Ley de Coordinación y Gobernanza de la Ciberseguridad)", "es"},
	"IT": {"IT", "Agenzia per la Cybersicurezza Nazionale (ACN)", "CSIRT Italia (ACN)", "Garante per la protezione dei dati personali", "D.lgs. 138/2024 (recepimento NIS2)", "it"},
	"BE": {"BE", "Centre pour la Cybersécurité Belgique (CCB)", "CERT.be (CCB)", "Autorité de protection des données (APD)", "loi NIS2 du 26 avril 2024", "fr"},
	"LU": {"LU", "Institut Luxembourgeois de Régulation (ILR)", "GOVCERT.LU / CIRCL", "Commission nationale pour la protection des données (CNPD)", "loi de transposition NIS2", "fr"},
	"CH": {"CH", "Office fédéral de la cybersécurité (OFCS)", "GovCERT.ch", "Préposé fédéral à la protection des données (PFPDT)", "hors UE : loi sur la sécurité de l'information (pas de NIS2)", "fr"},
	"IE": {"IE", "National Cyber Security Centre (NCSC)", "CSIRT-IE (NCSC)", "Data Protection Commission (DPC)", "NIS2 transposition (National Cyber Security Bill)", "en"},
	"NL": {"NL", "Rijksinspectie Digitale Infrastructuur / NCSC", "NCSC-NL", "Autoriteit Persoonsgegevens (AP)", "Cyberbeveiligingswet", "en"},
	"AT": {"AT", "Bundesministerium für Inneres (Cybersicherheitsbehörde)", "CERT.at", "Datenschutzbehörde (DSB)", "NISG 2024", "de"},
	"PT": {"PT", "Centro Nacional de Cibersegurança (CNCS)", "CERT.PT (CNCS)", "Comissão Nacional de Proteção de Dados (CNPD)", "transposição da Diretiva NIS2", "en"},
}

// AuthoritiesOf returns the authorities of a country (ISO 3166-1 alpha-2);
// France when unknown.
func AuthoritiesOf(country string) (Authorities, bool) {
	a, ok := authorities[strings.ToUpper(strings.TrimSpace(country))]
	if !ok {
		return authorities["FR"], false
	}
	return a, true
}

// Countries lists the countries known, sorted.
func Countries() []string {
	out := make([]string, 0, len(authorities))
	for c := range authorities {
		out = append(out, c)
	}
	sort.Strings(out)
	return out
}
