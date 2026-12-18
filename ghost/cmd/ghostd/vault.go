// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/vault"
)

// cmdVault manages the credential vault used by agentless collection (E2).
// The passphrase comes from GHOST_VAULT_PASSPHRASE (never a flag, so it is
// not left in shell history). Secret values also come from the environment,
// for the same reason.
//
//	ghostd vault add  -id lnx-ssh -kind ssh -scope 10.66.0.0/24 -label "SSH labo" -user roott
//	ghostd vault list -path /var/lib/ghost/vault.json
//	ghostd vault rotation -max-days 90
//	ghostd vault del  -id lnx-ssh
func cmdVault(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "usage: ghostd vault add|list|rotation|del ...")
		return exitUsage
	}
	fs := flag.NewFlagSet("vault "+args[0], flag.ContinueOnError)
	fs.SetOutput(stderr)
	path := fs.String("path", "/var/lib/ghost/vault.json", "vault `file`")
	id := fs.String("id", "", "credential id")
	kind := fs.String("kind", vault.KindSSH, "ssh, winrm, snmpv3, hypervisor, directory or api_token")
	label := fs.String("label", "", "human label")
	scope := fs.String("scope", "", "comma-separated CIDRs or host identifiers the credential may be used against (required for add)")
	user := fs.String("user", "", "username (add)")
	keyFile := fs.String("key-file", "", "SSH private key file (add)")
	secretFile := fs.String("secret-file", "", "file holding the secret (written by the console, 0600); SNMPv3: authkey:privkey")
	caFile := fs.String("ca-file", "", "server CA certificate, PEM (winrm, hypervisor)")
	platform := fs.String("platform", "", "hypervisor platform: proxmox or vsphere")
	authProto := fs.String("auth-proto", "SHA-256", "SNMPv3 authentication: SHA, SHA-224, SHA-256, SHA-384, SHA-512")
	privProto := fs.String("priv-proto", "AES", "SNMPv3 privacy: AES, AES-192, AES-256")
	maxDays := fs.Int("max-days", 90, "rotation: secrets older than this are due")
	if fs.Parse(args[1:]) != nil {
		return exitUsage
	}
	pass := os.Getenv("GHOST_VAULT_PASSPHRASE")
	if pass == "" {
		fmt.Fprintln(stderr, "set GHOST_VAULT_PASSPHRASE (the vault passphrase)")
		return exitUsage
	}
	v, err := vault.Open(*path, pass)
	if err != nil {
		return fail(stderr, err)
	}
	switch args[0] {
	case "list":
		for _, e := range v.List() {
			fmt.Fprintf(stdout, "%-20s %-10s %-24s scope=%s\n", e.ID, e.Kind, e.Label, strings.Join(e.Scope, ","))
		}
		return exitOK
	case "rotation":
		// B30: which secrets are due for rotation.
		if *maxDays < 1 || *maxDays > 3650 {
			return fail(stderr, fmt.Errorf("-max-days entre 1 et 3650"))
		}
		now := time.Now()
		due := v.Due(time.Duration(*maxDays)*24*time.Hour, now)
		for _, e := range due {
			fmt.Fprintf(stdout, "%-20s %-10s en service depuis %d jours : à renouveler (« Confier un accès » avec le même nom remplace le secret)\n", e.ID, e.Kind, int(e.Age(now).Hours()/24))
		}
		fmt.Fprintf(stdout, "%d secret(s) à renouveler sur %d (seuil %d jours)\n", len(due), len(v.List()), *maxDays)
		if len(due) > 0 {
			return 3
		}
		return exitOK
	case "del":
		if err := v.Delete(*id); err != nil {
			return fail(stderr, err)
		}
		fmt.Fprintf(stdout, "%s supprimé\n", *id)
		return exitOK
	case "add":
		if *id == "" || *scope == "" {
			fmt.Fprintln(stderr, "vault add needs -id and -scope")
			return exitUsage
		}
		secret := os.Getenv("GHOST_VAULT_SECRET")
		if *secretFile != "" {
			b, err := os.ReadFile(*secretFile) // #nosec G304 -- the console job's own file
			if err != nil {
				return fail(stderr, err)
			}
			secret = strings.TrimRight(string(b), "\r\n")
			if *kind == vault.KindSSH && strings.HasPrefix(strings.TrimSpace(secret), "-----BEGIN") && *keyFile == "" {
				*keyFile = *secretFile // a private key pasted or dropped as the secret
				secret = ""
			}
			if *kind == vault.KindSNMPv3 {
				a, p, ok := strings.Cut(secret, ":")
				if !ok {
					fmt.Fprintln(stderr, "snmpv3 : secret attendu « clé d'authentification:clé de chiffrement »")
					return exitUsage
				}
				_ = os.Setenv("GHOST_VAULT_AUTH_KEY", a)
				_ = os.Setenv("GHOST_VAULT_PRIV_KEY", p)
			} else if *kind == vault.KindHypervisor || *kind == vault.KindAPIToken {
				_ = os.Setenv("GHOST_VAULT_TOKEN", secret)
				if *user != "" {
					_ = os.Setenv("GHOST_VAULT_TOKEN", "")
				}
			}
		}
		s := vault.Secret{Username: *user, Password: secret, Platform: *platform}
		switch *kind {
		case vault.KindSNMPv3:
			s.Password = ""
			s.AuthProto, s.AuthKey = *authProto, os.Getenv("GHOST_VAULT_AUTH_KEY")
			s.PrivProto, s.PrivKey = *privProto, os.Getenv("GHOST_VAULT_PRIV_KEY")
			if s.AuthKey == "" || s.PrivKey == "" {
				fmt.Fprintln(stderr, "snmpv3 : définir GHOST_VAULT_AUTH_KEY et GHOST_VAULT_PRIV_KEY")
				return exitUsage
			}
		case vault.KindHypervisor, vault.KindAPIToken:
			if t := os.Getenv("GHOST_VAULT_TOKEN"); t != "" {
				s.Token = t
			}
		}
		if *caFile != "" {
			cb, err := os.ReadFile(*caFile) // #nosec G304 -- the operator's own CA file
			if err != nil {
				return fail(stderr, err)
			}
			s.CACert = string(cb)
		}
		if *keyFile != "" {
			kb, err := os.ReadFile(*keyFile) // #nosec G304 -- the operator's own key
			if err != nil {
				return fail(stderr, err)
			}
			s.PrivateKey = string(kb)
		}
		e := vault.Entry{ID: *id, Kind: *kind, Label: *label, Scope: splitComma(*scope)}
		if err := v.Put(e, s); err != nil {
			return fail(stderr, err)
		}
		fmt.Fprintf(stdout, "%s enregistré (portée %s)\n", *id, *scope)
		if *secretFile != "" || *keyFile != "" {
			fmt.Fprintln(stdout, "Le secret est chiffré dans le coffre et n'est plus affiché nulle part. Prochaine étape : « Relever les machines ».")
			return exitOK
		}
		fmt.Fprintln(stderr, "note : le secret vient de GHOST_VAULT_SECRET (mot de passe), GHOST_VAULT_TOKEN (jeton), GHOST_VAULT_AUTH_KEY et GHOST_VAULT_PRIV_KEY (SNMPv3) ou -key-file (clé), jamais d'un argument visible")
		return exitOK
	}
	fmt.Fprintln(stderr, "usage: ghostd vault add|list|rotation|del ...")
	return exitUsage
}
