package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/ctl"
	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
)

// cmdPerimeter declares, out of band, what a level 3 campaign may touch and
// signs its mandate (docs/ghost/GUIDE-UTILISATEUR.md, « Niveau 3 »). It is
// run on the GHOST server by an administrator, never from the console: the
// scope is never extended from a web session.
//
//	ghostd perimeter -data DIR -mandate m-labo -org labo -targets 10.66.0.30,10.66.0.40 \
//	    -operators sam -providers sam [-clients ana] [-days 30] [-out FILE]
//
// world.json gains the assets (with their declared ownership), operators,
// approvers, the campaign notification and the console delegation; the
// mandate is signed with the mandate officer key kept in DIR. Restart the
// daemon afterwards, then publish the mandate.
func cmdPerimeter(_ context.Context, args []string, stdout, stderr io.Writer) int {
	fs := newFlags("perimeter", stderr)
	data := fs.String("data", "/var/lib/ghost", "daemon data directory (world.json, signers)")
	mandate := fs.String("mandate", "", "mandate identifier, e.g. m-labo")
	org := fs.String("org", "", "organisation identifier, e.g. labo")
	targets := fs.String("targets", "", "addresses or host names in scope, comma-separated")
	operators := fs.String("operators", "", "console users who may run the checks, comma-separated")
	providers := fs.String("providers", "", "console users who approve for the auditor, comma-separated")
	clients := fs.String("clients", "", "console users who approve for the client (required from level 4), comma-separated")
	days := fs.Int("days", 30, "mandate validity in days (1 to 365)")
	rate := fs.Int("rate", 20, "maximum requests per second under this mandate")
	soc := fs.String("soc", "", "SOC or client contact warned of the campaign")
	out := fs.String("out", "", "signed mandate `file` (default DATA/perimetre/MANDATE.signed.json)")
	if fs.Parse(args) != nil || fs.NArg() != 0 {
		return exitUsage
	}
	if err := perimeter(perimeterInput{Data: *data, Mandate: *mandate, Org: *org, Targets: uniqueList(*targets), Operators: uniqueList(*operators),
		Providers: uniqueList(*providers), Clients: uniqueList(*clients), Days: *days, Rate: *rate, SOC: *soc, Out: *out, Now: time.Now().UTC()}, stdout); err != nil {
		return fail(stderr, err)
	}
	return exitOK
}

type perimeterInput struct {
	Data, Mandate, Org, SOC, Out           string
	Targets, Operators, Providers, Clients []string
	Days, Rate                             int
	Now                                    time.Time
}

var (
	rePerimeterID   = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)
	rePerimeterHost = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$`)
	rePerimeterUser = regexp.MustCompile(`^[a-z0-9][a-z0-9._@-]{0,63}$`)
)

// perimeterTechniques are the level 3 web checks a campaign announces.
var perimeterTechniques = []string{"exposed-resource-check", "web-exposure-check"}

func uniqueList(s string) []string {
	var out []string
	for _, p := range splitList(s) {
		if !slices.Contains(out, p) {
			out = append(out, p)
		}
	}
	return out
}

func perimeter(in perimeterInput, stdout io.Writer) error {
	switch {
	case !rePerimeterID.MatchString(in.Mandate):
		return errors.New("-mandate : identifiant attendu (minuscules, chiffres, . _ -), ex. m-labo")
	case !rePerimeterID.MatchString(in.Org):
		return errors.New("-org : identifiant attendu, ex. labo")
	case len(in.Targets) == 0:
		return errors.New("-targets : au moins une adresse ou un nom")
	case len(in.Operators) == 0 || len(in.Providers) == 0:
		return errors.New("-operators et -providers : au moins un utilisateur de la console chacun")
	case in.Days < 1 || in.Days > 365:
		return errors.New("-days : de 1 à 365")
	case strings.TrimSpace(in.SOC) == "" || len(in.SOC) > 200:
		return errors.New("-soc : contact prévenu de la campagne requis (équipe de sécurité ou responsable), ex. soc@exemple.fr")
	case in.Rate < 1 || in.Rate > 200:
		return errors.New("-rate : de 1 à 200")
	}
	for _, t := range in.Targets {
		if a, err := netip.ParseAddr(t); err == nil {
			if !a.IsPrivate() && !a.IsLoopback() {
				return fmt.Errorf("%s n'est pas une adresse privée : un actif public demande une preuve de propriété (DNS ou .well-known), à déclarer à la main", t)
			}
		} else if !rePerimeterHost.MatchString(t) {
			return fmt.Errorf("cible invalide : %q", t)
		}
	}
	people := slices.Concat(in.Operators, in.Providers, in.Clients)
	for _, u := range people {
		if !rePerimeterUser.MatchString(u) {
			return fmt.Errorf("utilisateur invalide : %q", u)
		}
	}
	path := filepath.Join(in.Data, "world.json")
	raw, err := os.ReadFile(path) // #nosec G304 -- the daemon's own scope file
	if err != nil {
		return err
	}
	var w ctl.World
	if err := json.Unmarshal(raw, &w); err != nil {
		return fmt.Errorf("world.json illisible : %w", err)
	}
	var assetIDs []string
	for _, t := range in.Targets {
		id := in.Org + "-" + strings.NewReplacer(".", "-", ":", "-").Replace(strings.ToLower(t))
		if len(id) > 64 {
			id = id[:64]
		}
		assetIDs = append(assetIDs, id)
		if !slices.ContainsFunc(w.Assets, func(a ctl.WorldAsset) bool { return a.ID == id }) {
			w.Assets = append(w.Assets, ctl.WorldAsset{ID: id, Org: in.Org, Kind: model.AssetHost, Identifier: t})
		}
		if !slices.ContainsFunc(w.Proofs, func(p ctl.WorldProof) bool { return p.Asset == id }) {
			w.Proofs = append(w.Proofs, ctl.WorldProof{Asset: id, Method: model.ProofAttested})
		}
	}
	for _, u := range in.Operators {
		if !slices.Contains(w.Operators, ctl.WorldMember{Mandate: in.Mandate, Subject: u}) {
			w.Operators = append(w.Operators, ctl.WorldMember{Mandate: in.Mandate, Subject: u})
		}
	}
	addApprover := func(u, role string) {
		a := ctl.WorldApprover{Mandate: in.Mandate, Subject: u, Role: role}
		if !slices.Contains(w.Approvers, a) {
			w.Approvers = append(w.Approvers, a)
		}
	}
	for _, u := range in.Providers {
		addApprover(u, "provider")
	}
	for _, u := range in.Clients {
		addApprover(u, "client")
	}
	nb, na := in.Now.Add(-time.Minute).Truncate(time.Second), in.Now.AddDate(0, 0, in.Days).Truncate(time.Second)
	campaign := "c-" + strings.TrimPrefix(in.Mandate, "m-")
	w.Notifications = slices.DeleteFunc(w.Notifications, func(n ctl.WorldNotification) bool { return n.Mandate == in.Mandate && n.Campaign == campaign })
	w.Notifications = append(w.Notifications, ctl.WorldNotification{Mandate: in.Mandate, Campaign: campaign, Techniques: perimeterTechniques, NotBefore: nb, NotAfter: na})
	// The console may act for these people (they log in to it themselves).
	for i := range w.ConsoleDelegates {
		for _, u := range people {
			if !slices.Contains(w.ConsoleDelegates[i].Subjects, u) {
				w.ConsoleDelegates[i].Subjects = append(w.ConsoleDelegates[i].Subjects, u)
			}
		}
	}
	nw, err := json.MarshalIndent(w, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".new"
	if err := os.WriteFile(tmp, append(nw, '\n'), 0o600); err != nil {
		return err
	}
	if _, err := ctl.LoadWorld(tmp); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("périmètre refusé, world.json inchangé : %w", err)
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	dst := in.Out
	if dst == "" {
		if err := os.MkdirAll(filepath.Join(in.Data, "perimetre"), 0o700); err != nil {
			return err
		}
		dst = filepath.Join(in.Data, "perimetre", in.Mandate+".signed.json")
	}
	version := 1
	if old, err := os.ReadFile(dst); err == nil { // #nosec G304 -- our own earlier output
		if om, err := ctl.DecodeMandate(old); err == nil {
			version = om.Version + 1 // a new declaration publishes a new version
		}
	}
	m := model.Mandate{ID: in.Mandate, OrgID: in.Org, AssetIDs: assetIDs, MaxLevel: model.L3, NotBefore: nb, NotAfter: na, Version: version,
		Rules: model.RulesOfEngagement{MaxRequestsPerSecond: in.Rate, SOCContact: in.SOC}}
	signed, err := ctl.SignMandate(in.Data, m, "officer", "officer-k1", in.Now)
	if err != nil {
		return err
	}
	b, err := ctl.EncodeMandate(signed)
	if err != nil {
		return err
	}
	if err := os.WriteFile(dst, b, 0o600); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "Périmètre enregistré : %d cible(s) %s, opérateurs %s, approbateurs %s.\n", len(in.Targets), strings.Join(in.Targets, ", "),
		strings.Join(in.Operators, ", "), strings.Join(slices.Concat(in.Providers, in.Clients), ", "))
	fmt.Fprintf(stdout, "Mandat %s version %d (niveau 3, campagne %s) signé, valable jusqu'au %s : %s\n", in.Mandate, version, campaign, na.Format("02/01/2006"), dst)
	return nil
}
