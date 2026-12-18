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
	level := fs.Int("level", 3, "highest level the mandate allows: 3, 4 or 5")
	preprod := fs.String("preprod", "", "level 5: preproduction targets (no real data), the only ones a change may touch")
	template := fs.Bool("template", false, "print the blank mandate form for the client, then stop")
	from := fs.String("from", "", "read everything from a filled mandate form `file` (see -template)")
	signed := fs.Bool("require-admin-signature", false, "with -from: the form must be signed by an instance administrator's registered key (forms left by the console)")
	adminKey := fs.String("admin-key", "", "register an instance administrator's approval key, given as the line \"cle: NAME ID PUBLIC\" printed by ghost-cle creer, then stop")
	if fs.Parse(args) != nil || fs.NArg() != 0 {
		return exitUsage
	}
	if *template {
		fmt.Fprint(stdout, ctl.MandateFormTemplate)
		return exitOK
	}
	if *adminKey != "" {
		if err := registerAdminKey(*data, *adminKey, stdout); err != nil {
			return fail(stderr, err)
		}
		return exitOK
	}
	in := perimeterInput{Data: *data, Mandate: *mandate, Org: *org, Targets: uniqueList(*targets), Operators: uniqueList(*operators),
		Providers: uniqueList(*providers), Clients: uniqueList(*clients), Days: *days, Rate: *rate, SOC: *soc, Out: *out, Now: time.Now().UTC(),
		Level: model.Level(*level), Preprod: uniqueList(*preprod)}
	if *from != "" {
		b, err := os.ReadFile(*from) // #nosec G304 -- the administrator's own form
		if err != nil {
			return fail(stderr, err)
		}
		if *signed {
			raw, err := os.ReadFile(filepath.Join(*data, "world.json"))
			if err != nil {
				return fail(stderr, err)
			}
			var w ctl.World
			if err := json.Unmarshal(raw, &w); err != nil {
				return fail(stderr, fmt.Errorf("world.json illisible : %w", err))
			}
			who, err := ctl.VerifyMandateForm(w, b)
			if err != nil {
				return fail(stderr, err)
			}
			fmt.Fprintf(stdout, "Formulaire signé par %s (administrateur de l'instance), signature vérifiée.\n", who)
		}
		f, err := ctl.ParseMandateForm(b)
		if err != nil {
			return fail(stderr, fmt.Errorf("formulaire %s : %w", *from, err))
		}
		in.Mandate, in.Org, in.Targets, in.Operators, in.Providers, in.Clients = f.Mandate, f.Org, f.Targets, f.Operators, f.Providers, f.Clients
		in.Days, in.Rate, in.SOC, in.Level, in.Preprod, in.Keys, in.Form = f.Days, f.Rate, f.SOC, f.Level, f.Preprod, f.Keys, b
	}
	if err := perimeter(in, stdout); err != nil {
		return fail(stderr, err)
	}
	return exitOK
}

type perimeterInput struct {
	Data, Mandate, Org, SOC, Out           string
	Targets, Operators, Providers, Clients []string
	Days, Rate                             int
	Now                                    time.Time
	Level                                  model.Level // 3 when zero
	Preprod                                []string    // level 5 targets
	Keys                                   []ctl.WorldApprovalKey
	Form                                   []byte // the client's filled form, kept with the mandate
}

var (
	rePerimeterID   = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)
	rePerimeterHost = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$`)
	rePerimeterUser = regexp.MustCompile(`^[a-z0-9][a-z0-9._@-]{0,63}$`)
)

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
	if in.Level == 0 {
		in.Level = model.L3
	}
	if in.Level < model.L3 || in.Level > model.L5 {
		return errors.New("-level : 3, 4 ou 5")
	}
	if err := (ctl.MandateForm{Level: in.Level, Targets: in.Targets, Preprod: in.Preprod, Clients: in.Clients}).CheckLevel(); err != nil {
		return err
	}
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
		pre := slices.Contains(in.Preprod, t)
		if i := slices.IndexFunc(w.Assets, func(a ctl.WorldAsset) bool { return a.ID == id }); i < 0 {
			w.Assets = append(w.Assets, ctl.WorldAsset{ID: id, Org: in.Org, Kind: model.AssetHost, Identifier: t, Preproduction: pre})
		} else if pre {
			w.Assets[i].Preproduction = true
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
	for _, k := range in.Keys {
		w.ApprovalKeys = slices.DeleteFunc(w.ApprovalKeys, func(o ctl.WorldApprovalKey) bool { return o.Subject == k.Subject && o.KeyID == k.KeyID })
		w.ApprovalKeys = append(w.ApprovalKeys, k)
	}
	nb, na := in.Now.Add(-time.Minute).Truncate(time.Second), in.Now.AddDate(0, 0, in.Days).Truncate(time.Second)
	campaign := "c-" + strings.TrimPrefix(in.Mandate, "m-")
	w.Notifications = slices.DeleteFunc(w.Notifications, func(n ctl.WorldNotification) bool { return n.Mandate == in.Mandate && n.Campaign == campaign })
	w.Notifications = append(w.Notifications, ctl.WorldNotification{Mandate: in.Mandate, Campaign: campaign, Techniques: ctl.TechniquesUpTo(in.Level), NotBefore: nb, NotAfter: na})
	// The console may act for these people (they log in to it themselves).
	for i := range w.ConsoleDelegates {
		for _, u := range people {
			if !slices.Contains(w.ConsoleDelegates[i].Subjects, u) {
				w.ConsoleDelegates[i].Subjects = append(w.ConsoleDelegates[i].Subjects, u)
			}
		}
	}
	if err := writeWorld(path, w); err != nil {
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
	m := model.Mandate{ID: in.Mandate, OrgID: in.Org, AssetIDs: assetIDs, MaxLevel: in.Level, NotBefore: nb, NotAfter: na, Version: version,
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
	if in.Form != nil {
		// The client's written authorisation stays next to the mandate.
		if err := os.WriteFile(strings.TrimSuffix(dst, ".signed.json")+".formulaire.txt", in.Form, 0o600); err != nil {
			return err
		}
	}
	fmt.Fprintf(stdout, "Périmètre enregistré : %d cible(s) %s, opérateurs %s, approbateurs %s.\n", len(in.Targets), strings.Join(in.Targets, ", "),
		strings.Join(in.Operators, ", "), strings.Join(slices.Concat(in.Providers, in.Clients), ", "))
	fmt.Fprintf(stdout, "Mandat %s version %d (niveaux 3 à %d, campagne %s) signé, valable jusqu'au %s : %s\n", in.Mandate, version, in.Level, campaign, na.Format("02/01/2006"), dst)
	if in.Level >= model.L4 {
		missing := []string{}
		for _, u := range slices.Concat(in.Providers, in.Clients) {
			if !slices.ContainsFunc(w.ApprovalKeys, func(k ctl.WorldApprovalKey) bool { return k.Subject == u }) {
				missing = append(missing, u)
			}
		}
		if len(missing) > 0 {
			fmt.Fprintf(stdout, "Attention : pas de clé d'approbation pour %s ; les actions de niveau 4 et 5 resteront refusées tant que leur clé publique n'est pas déclarée (section 4 du formulaire).\n", strings.Join(missing, ", "))
		}
	}
	return nil
}

// registerAdminKey adds an instance administrator's approval key to
// world.json. It is the one step that stays on the server: that key then
// vouches for the mandate forms loaded from the console, so it must never
// be registrable from a web session.
func registerAdminKey(data, line string, stdout io.Writer) error {
	p := strings.Fields(strings.TrimPrefix(strings.TrimSpace(line), "cle:"))
	if len(p) != 3 {
		return errors.New("-admin-key : la ligne « cle: NOM ID CLÉ-PUBLIQUE » affichée par ghost-cle creer est attendue")
	}
	form := "cle: " + strings.Join(p, " ") + "\n"
	f, err := ctl.ParseMandateFormKeys([]byte(form))
	if err != nil {
		return err
	}
	path := filepath.Join(data, "world.json")
	raw, err := os.ReadFile(path) // #nosec G304 -- the daemon's own scope file
	if err != nil {
		return err
	}
	var w ctl.World
	if err := json.Unmarshal(raw, &w); err != nil {
		return fmt.Errorf("world.json illisible : %w", err)
	}
	if !slices.Contains(w.InstanceAdmins, p[0]) {
		return fmt.Errorf("%s n'est pas administrateur de l'instance (world.json instance_admins)", p[0])
	}
	k := f[0]
	w.ApprovalKeys = slices.DeleteFunc(w.ApprovalKeys, func(o ctl.WorldApprovalKey) bool { return o.Subject == k.Subject && o.KeyID == k.KeyID })
	w.ApprovalKeys = append(w.ApprovalKeys, k)
	if err := writeWorld(path, w); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "Clé %s de %s enregistrée : les formulaires qu'il signe peuvent désormais être chargés depuis la console.\n", k.KeyID, k.Subject)
	return nil
}

// writeWorld replaces world.json only once the new one loads.
func writeWorld(path string, w ctl.World) error {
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
		return fmt.Errorf("refusé, world.json inchangé : %w", err)
	}
	return os.Rename(tmp, path)
}
