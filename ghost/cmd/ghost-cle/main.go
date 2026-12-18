// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

// Command ghost-cle is the approver's own tool. It runs on the approver's
// computer (Linux, Windows, macOS), never on the GHOST server, and contacts
// nobody: the private key never leaves that computer.
//
//	ghost-cle creer            -nom ana [-id ana-k1] [-dossier DIR]
//	ghost-cle approuver        -cle FICHIER -demande DEMANDE.json
//	ghost-cle signer-formulaire -cle FICHIER -formulaire MANDAT.txt
//
// creer writes NOM-ID.cle (the private key, readable by you only) and prints
// the "cle:" line to give for the mandate form. approuver prints the
// signature to paste in the console (levels 4 and 5). signer-formulaire
// (instance administrators) signs a filled mandate form so that it can be
// loaded from the console.
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/SamGhosted/SENTINEL/ghost/internal/ctl"
)

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

const usage = `ghost-cle : clé personnelle d'un approbateur GHOST (reste sur votre ordinateur)

  ghost-cle creer -nom VOTRE_NOM [-id ID] [-dossier DOSSIER]
      crée votre clé et affiche la ligne « cle: » à donner pour le mandat
  ghost-cle approuver -cle FICHIER.cle -demande DEMANDE.json
      signe une demande de niveau 4 ou 5 ; collez la signature dans la console
  ghost-cle signer-formulaire -cle FICHIER.cle -formulaire MANDAT.txt
      (administrateur) signe un formulaire de mandat pour le charger dans la console
`

var reName = regexp.MustCompile(`^[a-z0-9][a-z0-9._@-]{0,63}$`)

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	fs := flag.NewFlagSet("ghost-cle "+args[0], flag.ContinueOnError)
	fs.SetOutput(stderr)
	fail := func(err error) int { fmt.Fprintln(stderr, "erreur :", err); return 1 }
	switch args[0] {
	case "creer":
		name := fs.String("nom", "", "votre nom de compte dans la console GHOST")
		id := fs.String("id", "", "identifiant de la clé (par défaut NOM-k1)")
		dir := fs.String("dossier", ".", "dossier où écrire la clé")
		if fs.Parse(args[1:]) != nil || !reName.MatchString(*name) {
			fmt.Fprint(stderr, usage)
			return 2
		}
		if *id == "" {
			*id = *name + "-k1"
		}
		if !reName.MatchString(*id) {
			return fail(errors.New("-id : minuscules, chiffres, . _ @ -"))
		}
		path := filepath.Join(*dir, *name+"_"+*id+".cle")
		if _, err := os.Stat(path); err == nil { // #nosec G703 -- a local tool: the user's own folder
			return fail(fmt.Errorf("%s existe déjà : choisissez un autre -id (une clé ne s'écrase jamais)", path))
		}
		priv, pub, err := ctl.NewApproverKey()
		if err != nil {
			return fail(err)
		}
		f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) // #nosec G304 G703 -- a local tool: the user's own choice
		if err != nil {
			return fail(err)
		}
		if _, err := f.WriteString(priv); err != nil {
			_ = f.Close()
			return fail(err)
		}
		if err := f.Close(); err != nil {
			return fail(err)
		}
		fmt.Fprintf(stdout, "Clé privée écrite dans %s\n", path)
		fmt.Fprintln(stdout, "Gardez ce fichier pour vous seul (clé USB chiffrée, dossier protégé) : il ne doit jamais être envoyé ni copié sur le serveur GHOST.")
		fmt.Fprintln(stdout, "\nLigne à donner pour le formulaire de mandat (partie publique, sans risque) :")
		fmt.Fprintf(stdout, "\ncle: %s %s %s\n", *name, *id, pub)
		return 0
	case "approuver", "signer-formulaire":
		keyPath := fs.String("cle", "", "votre fichier de clé (NOM_ID.cle)")
		req := fs.String("demande", "", "la demande téléchargée depuis la console (JSON)")
		form := fs.String("formulaire", "", "le formulaire de mandat rempli")
		name := fs.String("nom", "", "votre nom (par défaut, pris dans le nom du fichier de clé)")
		id := fs.String("id", "", "identifiant de la clé (par défaut, pris dans le nom du fichier de clé)")
		if fs.Parse(args[1:]) != nil || *keyPath == "" {
			fmt.Fprint(stderr, usage)
			return 2
		}
		if *name == "" || *id == "" {
			base := strings.TrimSuffix(filepath.Base(*keyPath), ".cle")
			n, i, ok := strings.Cut(base, "_")
			if !ok {
				return fail(errors.New("donnez -nom et -id (le fichier de clé n'a pas la forme NOM_ID.cle)"))
			}
			if *name == "" {
				*name = n
			}
			if *id == "" {
				*id = i
			}
		}
		raw, err := os.ReadFile(*keyPath) // #nosec G304 G703 -- a local tool: the user's own key
		if err != nil {
			return fail(err)
		}
		k, err := ctl.ReadApproverKey(raw)
		if err != nil {
			return fail(err)
		}
		if args[0] == "approuver" {
			if *req == "" {
				return fail(errors.New("-demande requis"))
			}
			b, err := os.ReadFile(*req) // #nosec G304 G703 -- a local tool: the user's own file
			if err != nil {
				return fail(err)
			}
			r, err := ctl.DecodeRequestFile(b)
			if err != nil {
				return fail(err)
			}
			sig, err := ctl.SignApproval(k, *name, *id, r)
			if err != nil {
				return fail(err)
			}
			fmt.Fprintf(stdout, "Demande %s (niveau %v) approuvée par %s avec la clé %s.\nCollez cette signature dans la console, avec l'identifiant de clé %s :\n\n%s\n", r.ID, r.Level, *name, *id, *id, sig)
			return 0
		}
		if *form == "" {
			return fail(errors.New("-formulaire requis"))
		}
		b, err := os.ReadFile(*form) // #nosec G304 G703 -- a local tool: the user's own file
		if err != nil {
			return fail(err)
		}
		signed, err := ctl.SignMandateForm(k, *name, *id, b)
		if err != nil {
			return fail(fmt.Errorf("formulaire : %w", err))
		}
		out := strings.TrimSuffix(*form, filepath.Ext(*form)) + "-signe.txt"
		if err := os.WriteFile(out, signed, 0o600); err != nil { // #nosec G703 -- a local tool: next to the user's own form
			return fail(err)
		}
		fmt.Fprintf(stdout, "Formulaire signé : %s\nChargez-le dans la console : Évaluer › Mandats › « Charger un formulaire signé ».\n", out)
		return 0
	}
	fmt.Fprint(stderr, usage)
	return 2
}
