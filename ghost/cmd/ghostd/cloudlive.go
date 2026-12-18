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
	"net/http"
	"net/url"
	"os"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/audit"
	"github.com/SamGhosted/SENTINEL/ghost/internal/idacquire/cloudlive"
	"github.com/SamGhosted/SENTINEL/ghost/internal/vault"
)

// cmdCloudLive reads Entra ID or Azure (HTTP GET only, token from the
// vault, host within the credential's scope) or converts an AWS
// authorization-details export, into the cloud.v1 inventory (B44). The
// reading is journaled before it starts (fail closed) and after.
//
//	ghostd cloudlive -provider entra -credential entra-ro
//	ghostd cloudlive -provider azure -credential azure-ro -subscription ID
//	ghostd cloudlive -provider aws -account 123456789012 -in details.json
func cmdCloudLive(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := newFlags("cloudlive", stderr)
	data := fs.String("data", "/var/lib/ghost", "data directory (holds vault.json and the journal)")
	provider := fs.String("provider", "", "entra, azure or aws")
	cred := fs.String("credential", "", "vault credential `id` holding a read-only access token (entra, azure)")
	base := fs.String("base", "", "API base URL (default: the provider's public endpoint)")
	sub := fs.String("subscription", "", "Azure subscription id")
	account := fs.String("account", "", "AWS account id")
	in := fs.String("in", "", "AWS: output of aws iam get-account-authorization-details")
	out := fs.String("out", "", "write to this `file` (created, mode 0600); default standard output")
	operator := fs.String("operator", envOr("GHOST_OPERATOR", "ghost-cloudlive"), "who runs the reading (journal)")
	key := fs.String("key", envOr("GHOST_SIGNING_KEY_FILE", ""), "journal signing key `file`")
	if fs.Parse(args) != nil || fs.NArg() != 0 {
		return exitUsage
	}
	defaults := map[string]string{"entra": "https://graph.microsoft.com", "azure": "https://management.azure.com"}
	var token string
	switch *provider {
	case "entra", "azure":
		if *cred == "" || (*provider == "azure" && *sub == "") {
			return exitUsage
		}
		if *base == "" {
			*base = defaults[*provider]
		}
		u, err := url.Parse(*base)
		if err != nil {
			return fail(stderr, err)
		}
		pass := os.Getenv("GHOST_VAULT_PASSPHRASE")
		if pass == "" {
			fmt.Fprintln(stderr, "set GHOST_VAULT_PASSPHRASE (the vault passphrase)")
			return exitUsage
		}
		v, err := vault.Open(*data+"/vault.json", pass)
		if err != nil {
			return fail(stderr, err)
		}
		e, err := v.Get(*cred)
		if err != nil {
			return fail(stderr, err)
		}
		if e.Secret == nil || e.Secret.Token == "" {
			return fail(stderr, errors.New("cloudlive: the credential needs a token"))
		}
		if !scopeCovers(e.Scope, u.Hostname()) {
			return fail(stderr, fmt.Errorf("cloudlive: %s is outside the scope of credential %s: nothing read", u.Hostname(), *cred))
		}
		token = e.Secret.Token
	case "aws":
		if *account == "" || *in == "" {
			return exitUsage
		}
	default:
		return exitUsage
	}
	led, _, err := openHostAuditLedger(*data, *key, false)
	if err != nil {
		return fail(stderr, fmt.Errorf("journal unavailable, nothing read: %w", err))
	}
	defer led.Close()
	start := map[string]string{"provider": *provider, "base": *base, "credential": *cred, "subscription": *sub, "account": *account}
	if _, err := led.Append(ctx, audit.Event{Time: time.Now().UTC(), Actor: *operator, Kind: "cloudlive.start", Data: start}); err != nil {
		return fail(stderr, fmt.Errorf("journal unavailable, nothing read: %w", err))
	}
	client := &http.Client{Timeout: 60 * time.Second}
	var inv *cloudlive.Inventory
	switch *provider {
	case "entra":
		inv, err = cloudlive.Entra(ctx, client, *base, token)
	case "azure":
		inv, err = cloudlive.Azure(ctx, client, *base, token, *sub)
	case "aws":
		var b []byte
		if b, err = os.ReadFile(*in); err == nil { // #nosec G304 -- operator-supplied export
			inv, err = cloudlive.AWS(b, *account)
		}
	}
	done := map[string]string{"provider": *provider, "result": "ok"}
	if err != nil {
		done["result"], done["error"] = "failed", truncateErr(err)
	}
	if _, jerr := led.Append(ctx, audit.Event{Time: time.Now().UTC(), Actor: *operator, Kind: "cloudlive.done", Data: done}); jerr != nil && err == nil {
		err = fmt.Errorf("outcome not journaled: %w", jerr)
	}
	if err != nil {
		return fail(stderr, err)
	}
	b, _ := json.MarshalIndent(inv, "", "  ")
	if err := emit(*out, b, stdout); err != nil {
		return fail(stderr, err)
	}
	return exitOK
}
