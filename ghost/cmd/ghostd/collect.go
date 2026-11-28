package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"time"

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
	once := fs.Bool("once", false, "collect a single cycle and stop")
	period := fs.Duration("period", time.Hour, "time between cycles when running as a service")
	invPath := fs.String("inventory", "", "central inventory `file` to feed (default DATA/inventory/inventory.json); point it at the console workspace (…/console/inventory/inventory.json) for the Parc view")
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
	kh.OnFirstSee = func(host, fp string) { fmt.Fprintf(stderr, "collect: clé d'hôte de %s mémorisée (%s)\n", host, fp) }
	s := &collect.Scheduler{Vault: v, Known: kh, Script: sc, InvPath: inventoryPath(*data, *invPath), Period: *period,
		OnResult: func(host, dev string, err error) {
			if err != nil {
				fmt.Fprintf(stderr, "collect %s : %v\n", host, err)
				return
			}
			fmt.Fprintf(stdout, "collect %s : relevé importé (%s)\n", host, dev)
		}}
	if *once {
		if err := s.RunOnce(ctx); err != nil {
			return fail(stderr, err)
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
