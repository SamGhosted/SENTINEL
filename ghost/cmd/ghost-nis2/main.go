// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

// Command ghost-nis2 keeps the NIS2 incident register of an entity
// (docs/ghost/BLUE-NIS2.md): deadlines, drafts, and the record of what was
// sent. Every change to the register is journaled first (fail closed).
//
//	ghost-nis2 init   -register R.json -entity NAME [-authority "ANSSI (CERT-FR)"] [-dpa CNIL]
//	ghost-nis2 open   -register R.json -id ID -title T -aware-at RFC3339 -operator NAME
//	ghost-nis2 update -register R.json -id ID -operator NAME [-set field=value ...]
//	ghost-nis2 status -register R.json
//	ghost-nis2 draft  -register R.json -id ID -kind early-warning|notification|final|gdpr
//	ghost-nis2 sent   -register R.json -id ID -kind KIND -at RFC3339 -operator NAME
//	ghost-nis2 exempt -register R.json -id ID -kind KIND -reason TEXT -operator NAME
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/app"
	"github.com/SamGhosted/SENTINEL/ghost/internal/audit"
	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/nis2"
)

const ledgerDir = "nis2-ledger"

type sets []string

func (s *sets) String() string     { return strings.Join(*s, ",") }
func (s *sets) Set(v string) error { *s = append(*s, v); return nil }

func main() { os.Exit(run(context.Background(), os.Args[1:], time.Now, os.Stdout, os.Stderr)) }

func run(ctx context.Context, args []string, now func() time.Time, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "usage: ghost-nis2 init|open|update|status|draft|sent|exempt ...")
		return 2
	}
	cmd := args[0]
	fs := flag.NewFlagSet("ghost-nis2 "+cmd, flag.ContinueOnError)
	fs.SetOutput(stderr)
	reg := fs.String("register", "", "register `file`")
	entity := fs.String("entity", "", "entity name (init)")
	authority := fs.String("authority", "ANSSI (CERT-FR)", "national authority or CSIRT (init)")
	dpa := fs.String("dpa", "CNIL", "data protection authority (init)")
	id := fs.String("id", "", "incident id")
	title := fs.String("title", "", "incident title (open)")
	awareAt := fs.String("aware-at", "", "when the entity became aware, RFC 3339 (open)")
	kind := fs.String("kind", "", "report kind")
	at := fs.String("at", "", "sending time, RFC 3339 (sent)")
	reason := fs.String("reason", "", "why the report is not required (exempt)")
	operator := fs.String("operator", "", "person making the change")
	data := fs.String("data", ".ghost-dev", "journal directory")
	var set sets
	fs.Var(&set, "set", "field=value (update; repeatable): description, severity, indicators, root_cause, measures, handled, severe_disruption, financial_loss, harm_to_others, malicious, cross_border, personal_data")
	if fs.Parse(args[1:]) != nil || *reg == "" {
		fs.Usage()
		return 2
	}
	fail := func(err error) int { fmt.Fprintln(stderr, "error:", err); return 1 }
	if cmd == "init" {
		if *entity == "" {
			return fail(errors.New("init needs -entity"))
		}
		if _, err := os.Stat(*reg); err == nil { // #nosec G703 -- file named by the operator on the command line or in the configuration
			return fail(errors.New("the register exists already"))
		}
		return save(*reg, nis2.New(*entity, *authority, *dpa), stderr)
	}
	raw, err := os.ReadFile(*reg) // #nosec G703 -- file named by the operator on the command line or in the configuration
	if err != nil {
		return fail(err)
	}
	r, err := nis2.Parse(raw)
	if err != nil {
		return fail(err)
	}
	switch cmd {
	case "status":
		t := now()
		fmt.Fprintf(stdout, "Registre NIS2 — %s — %s\n", r.Entity, t.Format("2006-01-02 15:04 MST"))
		for _, in := range r.Incidents {
			a := nis2.Assess(in)
			sig := "probablement important"
			if !a.Likely {
				sig = "importance à établir"
				if len(a.Unknown) == 0 {
					sig = "non important selon les critères renseignés"
				}
			}
			fmt.Fprintf(stdout, "\n%s — %s (%s)\n", in.ID, in.Title, sig)
			for _, d := range nis2.Deadlines(in, t) {
				mark := map[string]string{"done": "✔", "exempt": "–", "late": "✖ EN RETARD", "due": "⏳", "waiting": "…"}[d.State]
				due := ""
				if !d.Due.IsZero() {
					due = " — échéance " + d.Due.Format("2006-01-02 15:04 MST")
				}
				fmt.Fprintf(stdout, "  %s %s%s : %s\n", mark, d.Label, due, d.Detail)
			}
		}
		return 0
	case "draft":
		in, err := r.Find(*id)
		if err != nil {
			return fail(err)
		}
		s, n, err := nis2.Draft(r, *in, *kind, now())
		if err != nil {
			return fail(err)
		}
		fmt.Fprint(stdout, s)
		if n > 0 {
			fmt.Fprintf(stderr, "%d élément(s) à compléter avant envoi\n", n)
		}
		return 0
	}
	if *operator == "" {
		return fail(errors.New("a change needs -operator"))
	}
	var change map[string]string
	switch cmd {
	case "open":
		t, err := time.Parse(time.RFC3339, *awareAt)
		if err != nil || *id == "" || *title == "" {
			return fail(errors.New("open needs -id, -title and -aware-at (RFC 3339)"))
		}
		if _, err := r.Find(*id); err == nil {
			return fail(errors.New("incident id already used"))
		}
		r.Incidents = append(r.Incidents, nis2.Incident{ID: *id, Title: *title, AwareAt: t, Sent: map[string]time.Time{}, Exempt: map[string]string{}})
		change = map[string]string{"title": *title, "aware_at": t.UTC().Format(time.RFC3339)}
	case "update":
		in, err := r.Find(*id)
		if err != nil {
			return fail(err)
		}
		change = map[string]string{}
		for _, kv := range set {
			k, v, ok := strings.Cut(kv, "=")
			if !ok {
				return fail(fmt.Errorf("-set %q: field=value expected", kv))
			}
			if err := apply(in, k, v); err != nil {
				return fail(err)
			}
			change["field."+k] = fmt.Sprint(len(v)) + " chars" // the journal records the change, not the content
		}
	case "sent", "exempt":
		in, err := r.Find(*id)
		if err != nil {
			return fail(err)
		}
		if _, _, err := nis2.Draft(r, *in, *kind, now()); err != nil {
			return fail(err)
		}
		if cmd == "sent" {
			t, err := time.Parse(time.RFC3339, *at)
			if err != nil {
				return fail(errors.New("sent needs -at (RFC 3339)"))
			}
			if in.Sent == nil {
				in.Sent = map[string]time.Time{}
			}
			in.Sent[*kind] = t
			change = map[string]string{"kind": *kind, "at": t.UTC().Format(time.RFC3339)}
		} else {
			if *reason == "" {
				return fail(errors.New("exempt needs -reason"))
			}
			if in.Exempt == nil {
				in.Exempt = map[string]string{}
			}
			in.Exempt[*kind] = *reason
			change = map[string]string{"kind": *kind, "reason": *reason}
		}
	default:
		fmt.Fprintln(stderr, "usage: ghost-nis2 init|open|update|status|draft|sent|exempt ...")
		return 2
	}
	if err := journal(ctx, *data, *operator, "nis2."+cmd, *id, change, now); err != nil {
		return fail(fmt.Errorf("journal unavailable, register not changed: %w", err))
	}
	return save(*reg, r, stderr)
}

func apply(in *nis2.Incident, k, v string) error {
	bp := func() (*bool, error) {
		switch strings.ToLower(v) {
		case "oui", "yes", "true":
			t := true
			return &t, nil
		case "non", "no", "false":
			f := false
			return &f, nil
		case "", "inconnu", "unknown":
			return nil, nil
		}
		return nil, fmt.Errorf("%s: oui, non ou inconnu", k)
	}
	var err error
	switch k {
	case "description":
		in.Description = v
	case "severity":
		in.Severity = v
	case "indicators":
		in.Indicators = v
	case "root_cause":
		in.RootCause = v
	case "measures":
		in.Measures = v
	case "handled":
		var p *bool
		if p, err = bp(); err == nil {
			in.Handled = p != nil && *p
		}
	case "severe_disruption":
		in.SevereDisruption, err = bp()
	case "financial_loss":
		in.FinancialLoss, err = bp()
	case "harm_to_others":
		in.HarmToOthers, err = bp()
	case "malicious":
		in.Malicious, err = bp()
	case "cross_border":
		in.CrossBorder, err = bp()
	case "personal_data":
		in.PersonalData, err = bp()
	default:
		return fmt.Errorf("unknown field %q", k)
	}
	return err
}

func save(path string, r nis2.Register, stderr io.Writer) int {
	b, _ := json.MarshalIndent(r, "", "  ")
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, append(b, '\n'), 0o600); err != nil { // #nosec G703 -- file named by the operator on the command line or in the configuration
		fmt.Fprintln(stderr, "error:", err)
		return 1
	}
	if err := os.Rename(tmp, path); err != nil { // #nosec G703 -- file named by the operator on the command line or in the configuration
		fmt.Fprintln(stderr, "error:", err)
		return 1
	}
	return 0
}

func journal(ctx context.Context, data, actor, kind, id string, d map[string]string, now func() time.Time) (err error) {
	if err := os.MkdirAll(data, 0o700); err != nil { // #nosec G703 -- file named by the operator on the command line or in the configuration
		return err
	}
	priv, _, err := app.LoadOrCreateKey(filepath.Join(data, "dev-signing.key"))
	if err != nil {
		return err
	}
	signer, err := audit.NewEd25519Signer(priv)
	if err != nil {
		return err
	}
	led, err := audit.OpenFileLedger(filepath.Join(data, ledgerDir), audit.Options{Signer: signer})
	if err != nil {
		return err
	}
	defer func() {
		if cerr := led.Close(); err == nil {
			err = cerr
		}
	}()
	t := now().UTC()
	if _, err = led.Append(ctx, audit.Event{Time: t, Actor: actor, Kind: kind, RequestID: "nis2-" + id + "-" + t.Format("20060102T150405.000000000Z"), Data: d}); err != nil {
		return err
	}
	_, err = led.Checkpoint(ctx)
	return err
}
