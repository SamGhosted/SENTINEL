// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package main

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/app"
	"github.com/SamGhosted/SENTINEL/ghost/internal/audit"
	"github.com/SamGhosted/SENTINEL/ghost/internal/confaudit"
	"github.com/SamGhosted/SENTINEL/ghost/internal/finding"
	"github.com/SamGhosted/SENTINEL/ghost/internal/mockaudit"
)

// cmdMockaudit is the mock certification audit (evolution E26,
// docs/ghost/AUDIT-A-BLANC.md).
//
//	ghostd mockaudit grid -role direction|informatique|rh|achats|services-generaux
//	ghostd mockaudit evidence-add -audit AUDIT.json -id DOC-ID -file F -operator NAME
//	ghostd mockaudit evidence-get -audit AUDIT.json -id DOC-ID -operator NAME -reason TEXT -out F
//	ghostd mockaudit run -audit AUDIT.json [-exports E.json,..] [-sets S.json,..] [-previous RESULT.json] -operator NAME -out DIR
func cmdMockaudit(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "usage: ghostd mockaudit grid|evidence-add|evidence-get|run ...")
		return exitUsage
	}
	sub, args := args[0], args[1:]
	fs := newFlags("mockaudit "+sub, stderr)
	role := fs.String("role", "", "interview role")
	auditPath := fs.String("audit", "", "mock audit file (ghost.mockaudit.v1)")
	id := fs.String("id", "", "document ID")
	file := fs.String("file", "", "document to deposit")
	operator := fs.String("operator", "", "person acting")
	reason := fs.String("reason", "", "reason of the access")
	out := fs.String("out", "", "output file or directory")
	exports := fs.String("exports", "", "configuration collector exports, comma-separated")
	sets := fs.String("sets", "", "findings sets of GHOST's engines, comma-separated")
	previous := fs.String("previous", "", "result of the previous mock audit (audit-a-blanc.json)")
	data := fs.String("data", envOr("GHOST_DATA_DIR", ".ghost-dev"), "data directory (journal, evidence store)")
	key := fs.String("key", os.Getenv("GHOST_SIGNING_KEY_FILE"), "journal and seal signing key `file`")
	storeKey := fs.String("store-key", os.Getenv("GHOST_EVIDENCE_KEY_FILE"), "evidence encryption key `file` (32 bytes; created if missing); default DATA/evidence.key")
	if fs.Parse(args) != nil {
		return exitUsage
	}
	if sub == "grid" {
		qs := mockaudit.Grid(*role)
		if len(qs) == 0 {
			fmt.Fprintf(stderr, "role: %s\n", strings.Join(mockaudit.Roles, ", "))
			return exitUsage
		}
		for _, q := range qs {
			fmt.Fprintf(stdout, "%s  [%s]\n  %s\n  À voir : %s\n\n", q.ID, strings.Join(q.Controls, ", "), q.Text, q.Expect)
		}
		return exitOK
	}
	if *auditPath == "" || *operator == "" {
		fs.Usage()
		return exitUsage
	}
	raw, err := os.ReadFile(*auditPath) // #nosec G304 -- operator-given file
	if err != nil {
		return fail(stderr, err)
	}
	var a mockaudit.Audit
	if err := json.Unmarshal(raw, &a); err != nil {
		return fail(stderr, err)
	}
	if err := a.Check(); err != nil {
		return fail(stderr, err)
	}
	led, _, err := openHostAuditLedger(*data, *key, false)
	if err != nil {
		return fail(stderr, fmt.Errorf("journal unavailable, nothing done: %w", err))
	}
	defer led.Close()
	defer led.Checkpoint(ctx) //nolint:errcheck // every entry is already durable
	doc := func() (int, error) {
		for i, d := range a.Documents {
			if d.ID == *id {
				return i, nil
			}
		}
		return 0, fmt.Errorf("document %q is not declared in the audit file", *id)
	}
	switch sub {
	case "evidence-add", "evidence-get":
		kp := *storeKey
		if kp == "" {
			kp = filepath.Join(*data, "evidence.key")
		}
		st, err := mockaudit.OpenStore(filepath.Join(*data, "mockaudit-evidence"), mockStoreKey(kp, stderr), led)
		if err != nil {
			return fail(stderr, err)
		}
		i, err := doc()
		if err != nil {
			return fail(stderr, err)
		}
		if sub == "evidence-get" {
			b, err := st.Get(ctx, a.Documents[i], *operator, *reason)
			if err != nil {
				return fail(stderr, err)
			}
			return writeOut(*out, string(b), stdout, stderr)
		}
		b, err := os.ReadFile(*file) // #nosec G304 -- operator-given file
		if err != nil {
			return fail(stderr, err)
		}
		h, err := st.Put(ctx, a.Documents[i], b, *operator)
		if err != nil {
			return fail(stderr, err)
		}
		a.Documents[i].SHA256 = h
		nb, _ := json.MarshalIndent(a, "", "  ")
		if err := os.WriteFile(*auditPath, nb, 0o600); err != nil {
			return fail(stderr, err)
		}
		fmt.Fprintf(stdout, "%s déposé (SHA-256 %s)\n", *id, h)
		return exitOK
	case "run":
		if *out == "" {
			fs.Usage()
			return exitUsage
		}
		var tech []mockaudit.TechItem
		var crs []confaudit.Report
		for _, f := range splitList(*exports) {
			b, err := os.ReadFile(f) // #nosec G304 -- operator-given file
			if err != nil {
				return fail(stderr, err)
			}
			r, err := confaudit.Audit(b)
			if err != nil {
				return fail(stderr, fmt.Errorf("%s: %w", f, err))
			}
			crs = append(crs, r)
		}
		tech = append(tech, mockaudit.FromConfig(crs)...)
		var fss []finding.Set
		for _, f := range splitList(*sets) {
			b, err := os.ReadFile(f) // #nosec G304 -- operator-given file
			if err != nil {
				return fail(stderr, err)
			}
			s, err := finding.ParseSet(b)
			if err != nil {
				return fail(stderr, fmt.Errorf("%s: %w", f, err))
			}
			fss = append(fss, s)
		}
		tech = append(tech, mockaudit.FromSets(fss)...)
		now := time.Now()
		r := mockaudit.Evaluate(a, tech, now)
		var prev *mockaudit.Progress
		if *previous != "" {
			b, err := os.ReadFile(*previous) // #nosec G304 -- operator-given file
			if err != nil {
				return fail(stderr, err)
			}
			var old mockaudit.Result
			if err := json.Unmarshal(b, &old); err != nil || len(old.Controls) == 0 {
				return fail(stderr, errors.New("previous: not a mock audit result"))
			}
			p := mockaudit.Compare(old, r)
			prev = &p
		}
		priv, _, err := app.LoadOrCreateKey(mockSigningKey(*data, *key))
		if err != nil {
			return fail(stderr, err)
		}
		ds, err := mockaudit.Deliverables(a, r, prev, priv, now)
		if err != nil {
			return fail(stderr, err)
		}
		if err := os.MkdirAll(*out, 0o700); err != nil {
			return fail(stderr, err)
		}
		m := map[string]string{"organisation": a.Organisation, "date": a.Date, "readiness": r.Readiness.Level}
		for _, d := range ds {
			sj, _ := json.MarshalIndent(d.Seal, "", "  ")
			if err := os.WriteFile(filepath.Join(*out, d.Name), d.Body, 0o600); err != nil {
				return fail(stderr, err)
			}
			if err := os.WriteFile(filepath.Join(*out, d.Name+".seal"), sj, 0o600); err != nil {
				return fail(stderr, err)
			}
			m[d.Name] = d.Seal.FileSHA
		}
		if _, err := led.Append(ctx, audit.Event{Time: now.UTC(), Actor: *operator, Kind: "mockaudit.report", Data: m}); err != nil {
			return fail(stderr, err)
		}
		x := r.Readiness
		fmt.Fprintf(stdout, "%s — %d %% ; %d conformes, %d partiels, %d non conformes, %d non évaluées ; %d majeure(s), %d mineure(s) ; %d action(s)\nlivrables scellés dans %s\n",
			x.Level, x.Percent, x.Conform, x.Partly, x.NotConform, x.NotAssessed, x.Majors, x.Minors, len(r.Plan), *out)
		return exitOK
	}
	fs.Usage()
	return exitUsage
}

func mockSigningKey(data, key string) string {
	if key != "" {
		return key
	}
	return filepath.Join(data, "dev-signing.key")
}

// mockStoreKey reads the evidence key, creating it (0600) on first use.
func mockStoreKey(p string, stderr io.Writer) []byte {
	b, err := os.ReadFile(p) // #nosec G304 G703 -- operator key file
	if err == nil && len(b) == 32 {
		return b
	}
	if !os.IsNotExist(err) {
		return nil // OpenStore refuses a bad key
	}
	k := make([]byte, 32)
	if _, err := rand.Read(k); err != nil {
		return nil
	}
	if os.MkdirAll(filepath.Dir(p), 0o700) != nil || os.WriteFile(p, k, 0o600) != nil { // #nosec G703 -- file named by the operator on the command line or in the configuration
		return nil
	}
	fmt.Fprintf(stderr, "clé de chiffrement des preuves créée : %s (à sauvegarder dans le coffre)\n", p)
	return k
}
