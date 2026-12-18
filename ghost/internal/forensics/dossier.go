// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package forensics

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/cabinet"
)

// DossierFormat names an investigation file.
const DossierFormat = "ghost.forensics.dossier.v1"

// Fact is a statement of the investigator, dated and signed by name.
type Fact struct {
	At     string `json:"at"`
	Author string `json:"author"`
	Text   string `json:"text"`
}

// Dossier is the investigation file.
type Dossier struct {
	Format   string            `json:"format"`
	Case     string            `json:"case"`
	Incident string            `json:"incident,omitempty"` // incident case (E16)
	NIS2     string            `json:"nis2,omitempty"`     // NIS2 register reference
	Title    string            `json:"title"`
	Built    string            `json:"built"`
	BuiltBy  string            `json:"built_by"`
	Facts    []Fact            `json:"facts"`
	Timeline []Event           `json:"timeline"`
	Hits     []Hit             `json:"indicators"`
	Exfil    []Exfil           `json:"exfiltration"`
	Evidence []Item            `json:"evidence"`
	Checks   []Check           `json:"checks,omitempty"`
	Missing  map[string]string `json:"missing,omitempty"`
	Limits   []string          `json:"limits"`
}

// AnalyseOptions are the inputs of the analysis besides the artefacts.
type AnalyseOptions struct {
	Title, Incident, NIS2 string
	Facts                 []Fact
	Indicators            Indicators
	Scanner               Scanner
	Flows                 []Flow
	Exfil                 ExfilOptions
	Ref                   time.Time // collection time (syslog without year)
}

// Analyse reads the stored artefacts of a case (each read is journaled)
// and builds the file.
func Analyse(ctx context.Context, l *Locker, caseID, who string, o AnalyseOptions) (Dossier, error) {
	items := l.Items(caseID)
	if len(items) == 0 {
		return Dossier{}, errors.New("forensics: no evidence in this case")
	}
	if o.Ref.IsZero() {
		o.Ref = l.now()
	}
	d := Dossier{Format: DossierFormat, Case: caseID, Incident: o.Incident, NIS2: o.NIS2, Title: o.Title, Built: l.now().UTC().Format(time.RFC3339), BuiltBy: who,
		Facts: o.Facts, Evidence: items}
	content := map[string][]byte{}
	var parts [][]Event
	for _, it := range items {
		if !it.Stored {
			continue
		}
		b, err := l.Read(ctx, it.ID, who, "analyse du dossier "+caseID)
		if err != nil {
			return Dossier{}, err
		}
		content[it.ID] = b
		host, _, _ := strings.Cut(it.Origin, ":")
		parts = append(parts, Parse(it, host, b, o.Ref))
	}
	d.Timeline = Timeline(parts...)
	d.Hits = SearchIndicators(items, content, o.Indicators, o.Scanner)
	d.Exfil = DetectExfiltration(d.Timeline, o.Flows, o.Exfil)
	d.Limits = []string{
		"les heures marquées « approx. » sont celles de la modification du fichier, pas de l'événement",
		"la mémoire vive et les images disque sont enregistrées (empreintes, opérateur, scellé) ; leur analyse se fait hors ligne avec des outils spécialisés",
		"les ruches du registre, Amcache et ShimCache sont conservées comme preuves ; leur lecture détaillée se fait avec des outils spécialisés",
		"un attaquant ayant les droits root ou administrateur peut avoir modifié les journaux avant la collecte : les traces absentes ne prouvent pas l'absence d'activité",
	}
	if o.Scanner == nil {
		d.Limits = append(d.Limits, "aucune règle de contenu (YARA, E8) n'a été appliquée")
	}
	return d, nil
}

// Text renders the file in French.
func (d Dossier) Text() string {
	var b strings.Builder
	fmt.Fprintf(&b, "GHOST — dossier d'investigation %s\n%s\n", d.Case, d.Title)
	if d.Incident != "" || d.NIS2 != "" {
		fmt.Fprintf(&b, "Incident : %s — registre NIS2 : %s\n", d.Incident, d.NIS2)
	}
	fmt.Fprintf(&b, "Établi le %s par %s\n\n", d.Built, d.BuiltBy)
	if len(d.Facts) > 0 {
		b.WriteString("FAITS\n")
		for _, f := range d.Facts {
			fmt.Fprintf(&b, "- %s (%s) : %s\n", f.At, f.Author, f.Text)
		}
		b.WriteByte('\n')
	}
	if len(d.Exfil) > 0 {
		b.WriteString("SIGNES D'EXFILTRATION\n")
		for _, x := range d.Exfil {
			fmt.Fprintf(&b, "- %s [%s] %s (preuves : %s)\n", x.At.Format(time.RFC3339), x.Kind, x.Summary, strings.Join(x.Evidence, ", "))
		}
		b.WriteByte('\n')
	}
	if len(d.Hits) > 0 {
		b.WriteString("INDICATEURS TROUVÉS\n")
		for _, h := range d.Hits {
			fmt.Fprintf(&b, "- %s (%s) dans %s [%s], ligne %d : %s\n", h.Indicator, h.Type, h.Artefact, h.Item, h.Line, h.Excerpt)
		}
		b.WriteByte('\n')
	}
	b.WriteString("CHRONOLOGIE\n")
	for _, e := range d.Timeline {
		approx := ""
		if e.Approx {
			approx = " (approx.)"
		}
		fmt.Fprintf(&b, "%s%s  %-13s %s — %s [%s]\n", e.Time.Format("2006-01-02 15:04:05Z"), approx, e.Kind, e.Host, e.Summary, e.Item)
	}
	b.WriteString("\nPREUVES (chaîne de conservation)\n")
	for _, it := range d.Evidence {
		where := "conservée chiffrée par GHOST"
		if !it.Stored {
			where = "conservée hors de GHOST : " + it.External
		}
		fmt.Fprintf(&b, "- %s %s (%s) — SHA-256 %s, %d octets\n  origine : %s ; auteur : %s ; outil : %s ; le %s ; registre n° %d ; %s\n  effet sur la source : %s\n",
			it.ID, it.Name, it.Kind, it.SHA256, it.Size, it.Origin, it.Author, it.Tool, it.At, it.LedgerSeq, where, it.Effect)
		if it.Seal != "" || it.Blocker != "" {
			fmt.Fprintf(&b, "  scellé : %s ; bloqueur d'écriture : %s\n", it.Seal, it.Blocker)
		}
	}
	if len(d.Checks) > 0 {
		b.WriteString("\nVÉRIFICATION AU REGISTRE\n")
		for _, c := range d.Checks {
			ok := "ÉCHEC"
			if c.OK {
				ok = "conforme"
			}
			fmt.Fprintf(&b, "- %s : %s — %s\n", c.Item, ok, c.Detail)
		}
	}
	b.WriteString("\nLIMITES\n")
	for _, l := range d.Limits {
		fmt.Fprintf(&b, "- %s\n", l)
	}
	return b.String()
}

// Export returns the file (JSON and text) with a detached seal of each
// (Ed25519, as the reports, E11).
func (d Dossier) Export(priv ed25519.PrivateKey, now time.Time) (js, txt []byte, jsSeal, txtSeal cabinet.Seal, err error) {
	js, err = json.MarshalIndent(d, "", "  ")
	if err != nil {
		return
	}
	txt = []byte(d.Text())
	return js, txt, cabinet.SealBytes(js, priv, now), cabinet.SealBytes(txt, priv, now), nil
}
