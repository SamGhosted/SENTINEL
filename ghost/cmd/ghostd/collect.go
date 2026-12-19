// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/audit"
	"github.com/SamGhosted/SENTINEL/ghost/internal/collect"
	"github.com/SamGhosted/SENTINEL/ghost/internal/vault"
)

// cmdCollect runs agentless collection against the hosts the vault covers,
// feeding the central inventory (E2). With -once it collects a single cycle;
// otherwise it runs as a service on -period. Read-only throughout.
//
//	ghostd collect -data /var/lib/ghost -script /usr/local/share/ghost/collectors/collect-linux.sh -once
func cmdCollect(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := newFlags("collect", stderr)
	data := fs.String("data", "/var/lib/ghost", "data directory (holds vault.json, known-hosts.json, inventory/)")
	script := fs.String("script", "/usr/local/share/ghost/collectors/collect-linux.sh", "Linux collector `file` run read-only over SSH")
	winScript := fs.String("windows-script", "/usr/local/share/ghost/collectors/collect-windows.ps1", "Windows collector `file` run read-only over WinRM (HTTPS)")
	operator := fs.String("operator", envOr("GHOST_OPERATOR", "ghost-collect"), "who runs the collection (journal)")
	key := fs.String("key", envOr("GHOST_SIGNING_KEY_FILE", ""), "journal signing key `file`")
	once := fs.Bool("once", false, "collect a single cycle and stop")
	period := fs.Duration("period", time.Hour, "time between cycles when running as a service")
	invPath := fs.String("inventory", "", "central inventory `file` to feed (default DATA/inventory/inventory.json); point it at the console workspace (…/console/inventory/inventory.json) for the Parc view")
	exports := fs.String("exports", "", "`directory` where each raw export is also written (HOST.json), for the console to import")
	if fs.Parse(args) != nil || fs.NArg() != 0 {
		return exitUsage
	}
	pass := os.Getenv("GHOST_VAULT_PASSPHRASE")
	if pass == "" {
		fmt.Fprintln(stderr, "set GHOST_VAULT_PASSPHRASE (the vault passphrase)")
		return exitUsage
	}
	sc, err := os.ReadFile(*script) // #nosec G304 -- the installed collector
	if err != nil {
		return fail(stderr, err)
	}
	v, err := vault.Open(*data+"/vault.json", pass)
	if err != nil {
		return fail(stderr, err)
	}
	kh, err := collect.LoadKnownHosts(*data + "/known-hosts.json")
	if err != nil {
		return fail(stderr, err)
	}
	ws, _ := os.ReadFile(*winScript) // #nosec G304 -- the installed collector; optional
	led, _, err := openHostAuditLedger(*data, *key, false)
	if err != nil {
		return fail(stderr, fmt.Errorf("journal unavailable, nothing collected: %w", err))
	}
	defer led.Close()
	kh.OnFirstSee = func(host, fp string) { fmt.Fprintf(stderr, "collect: clé d'hôte de %s mémorisée (%s)\n", host, fp) }
	collected, failed := 0, 0
	s := &collect.Scheduler{
		OnPlan: func(ts []collect.Target) {
			if len(ts) == 0 {
				fmt.Fprintln(stdout, "Aucune machine à relever : aucune machine du parc n'est couverte par un accès du coffre.\n"+
					"Vérifiez que la machine figure dans Résultats › Parc (lancez d'abord « Évaluer le réseau ») et que le réseau de l'accès (ex. 10.66.0.30/32) la contient.")
				return
			}
			fmt.Fprintf(stdout, "%d machine(s) à relever :\n", len(ts))
			for _, t := range ts {
				fmt.Fprintf(stdout, "  • %s avec l'accès « %s » (%s)", t.Host, t.CredentialID, t.Kind)
				for _, f := range t.Fallbacks {
					fmt.Fprintf(stdout, ", puis « %s » si refusé", f.CredentialID)
				}
				fmt.Fprintln(stdout)
			}
		},
		OnExport: func(host string, raw []byte) {
			if *exports == "" {
				return
			}
			_ = os.MkdirAll(*exports, 0o700)
			_ = os.WriteFile(filepath.Join(*exports, strings.NewReplacer(":", "_", "/", "_").Replace(host)+".json"), raw, 0o600)
		},
		Vault: v, Known: kh, Script: sc, WindowsScript: ws, InvPath: inventoryPath(*data, *invPath), Period: *period,
		BeforeEach: func(t collect.Target) error {
			// Journaled before any connection (fail closed).
			_, err := led.Append(ctx, audit.Event{Time: time.Now().UTC(), Actor: *operator, Kind: "collect.start",
				Data: map[string]string{"host": t.Host, "kind": t.Kind, "credential": t.CredentialID}})
			return err
		},
		OnRefused: func(t collect.Target, err error) {
			fmt.Fprintf(stdout, "  … %s : l'accès « %s » est refusé par la machine, essai de l'accès suivant\n", t.Host, t.CredentialID)
		},
		OnResult: func(host, dev string, err error) {
			res := map[string]string{"host": host, "result": dev}
			if err != nil {
				res["error"] = err.Error()
			}
			_, _ = led.Append(ctx, audit.Event{Time: time.Now().UTC(), Actor: *operator, Kind: "collect.done", Data: res})
			if err != nil {
				failed++
				fmt.Fprintf(stdout, "✗ %s : échec — %s\n", host, explainCollectError(err))
				return
			}
			collected++
			fmt.Fprintf(stdout, "✓ %s : relevé réussi\n", host)
		}}
	if *once {
		if err := s.RunOnce(ctx); err != nil {
			return fail(stderr, err)
		}
		fmt.Fprintf(stdout, "Bilan : %d machine(s) relevée(s), %d échec(s).\n", collected, failed)
		if collected == 0 && failed > 0 {
			return exitError
		}
		return exitOK
	}
	if err := s.Run(ctx); err != nil && ctx.Err() == nil {
		return fail(stderr, err)
	}
	return exitOK
}

// inventoryPath is the inventory the collection feeds: the one given, or the
// conventional one under the data directory.
func inventoryPath(data, given string) string {
	if given != "" {
		return given
	}
	return data + "/inventory/inventory.json"
}

// explainCollectError turns a collection error into a sentence a console
// user can act on.
func explainCollectError(err error) string {
	m := err.Error()
	switch {
	case strings.Contains(m, "unable to authenticate"), strings.Contains(m, "no supported methods remain"):
		return "compte ou mot de passe refusé par la machine (vérifiez l'accès dans le coffre)"
	case strings.Contains(m, "no common algorithm"):
		return "le serveur SSH de la machine est trop ancien : il ne propose que des algorithmes abandonnés (" + m + ")"
	case strings.Contains(m, "host key mismatch"), strings.Contains(m, "knownhosts"):
		return "la clé d'identité SSH de la machine a changé depuis le dernier relevé : connexion refusée par prudence"
	case strings.Contains(m, "connection refused"):
		return "port SSH fermé sur la machine"
	case strings.Contains(m, "i/o timeout"), strings.Contains(m, "no route"):
		return "machine injoignable (pare-feu ou machine éteinte)"
	}
	return m
}
