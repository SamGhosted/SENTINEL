// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

// Command ghost-updater keeps GHOST's knowledge bases up to date
// (evolution E21, decision D40). It is the only GHOST component that
// downloads them: the engines and the console stay offline. Run it under
// its own system account, from a systemd timer or as a service ("run").
//
//	ghost-updater run      [-workspace DIR] [-trust FILE] [-bases kev,epss,...] [-mirror URL]
//	ghost-updater once     [-force] ...             one round now
//	ghost-updater import   -dir MEDIA ...           install from removable media
//	ghost-updater status   ...                      state of every base (JSON)
//	ghost-updater rollback -base NAME ...           previous version back in service
//	ghost-updater seal     -base NAME -in FILE -key KEY -key-id ID [-source S] -out FILE
//	                                                 (publisher side) sign a base
//
// Every install and rollback is journaled first in the updater's own
// signed ledger (<workspace>/bases/ledger); failures, stale bases and
// refused contents are alerted through the notification channels of the
// environment (GHOST_BLUE_NOTIFY_*, as the blue module).
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"github.com/SamGhosted/SENTINEL/ghost/internal/pqsig"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/app"
	"github.com/SamGhosted/SENTINEL/ghost/internal/audit"
	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/notify"
	"github.com/SamGhosted/SENTINEL/ghost/internal/threatintel"
	"github.com/SamGhosted/SENTINEL/ghost/internal/updater"
)

// Environment of the service (no secret: the mirror is public, the bases
// are signed).
const (
	EnvMirror = "GHOST_UPDATER_MIRROR" // https URL of the publisher's mirror
	EnvBases  = "GHOST_UPDATER_BASES"  // comma-separated bases (default kev,epss)
	EnvTrust  = "GHOST_UPDATER_TRUST"  // trust file of the signing keys
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	os.Exit(run(ctx, os.Args[1:], os.Getenv, os.Stdout, os.Stderr))
}

func usage(stderr io.Writer) int {
	fmt.Fprintln(stderr, "usage: ghost-updater run|once|import|status|rollback|seal [flags]")
	return 2
}

func run(ctx context.Context, args []string, getenv func(string) string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		return usage(stderr)
	}
	cmd := args[0]
	if cmd == "-h" || cmd == "--help" || cmd == "help" {
		usage(stderr)
		fmt.Fprintln(stderr, "  once: one round now; run: the service loop; status: installed versions; rollback -base B; import -dir D; seal (publisher)")
		fmt.Fprintln(stderr, "  -workspace DIR (default /var/lib/ghost-console/main); without a publisher the bases come from the official sources")
		return 0
	}
	fs := flag.NewFlagSet("ghost-updater "+cmd, flag.ContinueOnError)
	fs.SetOutput(stderr)
	ws := fs.String("workspace", "/var/lib/ghost-console/main", "console workspace: bases installed in pkgdb/, state in bases/")
	trust := fs.String("trust", getenv(EnvTrust), "trust `file` of the base signing keys")
	bases := fs.String("bases", def(getenv(EnvBases), "kev,epss"), "bases to keep: kev, epss, intel, osv-<ecosystem>")
	mirror := fs.String("mirror", getenv(EnvMirror), "https `URL` of the publisher's mirror")
	force := fs.Bool("force", false, "once: fetch every base, due or not")
	dir := fs.String("dir", "", "import: directory of the removable media")
	base := fs.String("base", "", "rollback, seal: base name")
	in := fs.String("in", "", "seal: the base file to sign")
	keyPath := fs.String("key", "", "seal: Ed25519 private key file (publisher)")
	keyID := fs.String("key-id", "", "seal: identifier of the key in the trust file")
	source := fs.String("source", "", "seal: where the base comes from")
	out := fs.String("out", "", "seal: output file")
	classical := fs.Bool("classical", false, "seal: Ed25519 alone (installations not yet migrated)")
	official := fs.Bool("official", false, "once, run: fetch from the official sources (CISA, EPSS, OSV) when no publisher is configured")
	if fs.Parse(args[1:]) != nil || fs.NArg() != 0 {
		return 2
	}
	fail := func(err error) int { fmt.Fprintln(stderr, "error:", err); return 1 }
	if cmd == "seal" {
		return seal(*base, *in, *keyPath, *keyID, *source, *out, *classical, stdout, stderr)
	}
	if cmd == "status" {
		st, err := updater.ReadState(filepath.Join(*ws, "bases"))
		if err != nil {
			return fail(err)
		}
		return printJSON(stdout, st)
	}
	// Official mode: used when asked, or when no publisher is configured.
	// The signed publisher stays preferred.
	useOfficial := (cmd == "once" || cmd == "run") && (*official || (*trust == "" && *mirror == ""))
	if useOfficial && getenv(EnvBases) == "" && !flagSet(fs, "bases") {
		// Home mode: the DNS filter's list of dangerous domains.
		if st, err := os.Stat(filepath.Join(*ws, "maison")); err == nil && st.IsDir() { // #nosec G703 -- workspace named by the operator on the command line
			*bases += ",dns-malware,dns-phishing"
		}
		// Keep up to date the distribution indexes already downloaded.
		idx, _ := filepath.Glob(filepath.Join(*ws, "pkgdb", "osv-*.idx.gz"))
		for _, p := range idx {
			if b := strings.TrimSuffix(filepath.Base(p), ".idx.gz"); updater.BaseRE.MatchString(b) {
				*bases += "," + b
			}
		}
	}
	u, closeLedger, err := open(*ws, *trust, *bases, getenv)
	if err != nil && cmd == "once" && errors.Is(err, syscall.EWOULDBLOCK) {
		// The service (ghost-updater run) holds the ledger: hand it the
		// round and wait for its outcome instead of failing.
		return handOver(filepath.Join(*ws, "bases"), stdout, stderr)
	}
	if err != nil {
		return fail(err)
	}
	defer closeLedger()
	switch cmd {
	case "once", "run":
		var f updater.Fetcher
		if useOfficial {
			f, err = officialFetcher(*ws)
		} else {
			f, err = fetcher(*mirror)
		}
		if err != nil {
			return fail(err)
		}
		if cmd == "once" {
			res, err := u.Run(ctx, f, *force)
			if err != nil {
				return fail(err)
			}
			code := printJSON(stdout, res)
			for _, r := range res {
				if r.Outcome == "failed" {
					code = 1
				}
			}
			return code
		}
		// run: check every minute (a request from the console is taken at
		// once), fetch what is due.
		t := time.NewTicker(10 * time.Second)
		defer t.Stop()
		for {
			if u.Due() {
				if res, err := u.Run(ctx, f, false); err != nil {
					fmt.Fprintln(stderr, "ghost-updater:", err)
				} else {
					for _, r := range res {
						if r.Outcome != "skipped" {
							fmt.Fprintf(stderr, "ghost-updater: %s %s %s %s\n", r.Base, r.Outcome, r.Version, r.Error)
						}
					}
				}
			}
			select {
			case <-ctx.Done():
				return 0
			case <-t.C:
			}
		}
	case "import":
		if *dir == "" {
			return usage(stderr)
		}
		res, err := u.Import(ctx, *dir)
		if err != nil {
			return fail(err)
		}
		return printJSON(stdout, res)
	case "rollback":
		res, err := u.Rollback(ctx, *base)
		if err != nil {
			return fail(err)
		}
		return printJSON(stdout, res)
	}
	return usage(stderr)
}

// handOver asks the running service for an update round (the console's
// request) and waits for it, then prints the state of each base.
func handOver(stateDir string, stdout, stderr io.Writer) int {
	asked := time.Now().UTC()
	if err := updater.Request(stateDir, asked); err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 1
	}
	fmt.Fprintln(stderr, "ghost-updater: the service is running; update round handed over to it")
	deadline := time.Now().Add(handOverWait)
	for time.Now().Before(deadline) {
		time.Sleep(handOverPoll)
		st, err := updater.ReadState(stateDir)
		if err != nil || !st.Requested.IsZero() {
			continue
		}
		code := printJSON(stdout, st.Bases)
		for _, b := range st.Bases {
			if b.State == "failed" && !b.Checked.Before(asked) {
				code = 1
			}
		}
		return code
	}
	fmt.Fprintln(stderr, "error: the update service did not take the request in time (systemctl status ghost-updater@INSTANCE)")
	return 1
}

var handOverWait, handOverPoll = 15 * time.Minute, 2 * time.Second

func flagSet(fs *flag.FlagSet, name string) (set bool) {
	fs.Visit(func(f *flag.Flag) { set = set || f.Name == name })
	return set
}

func def(v, d string) string {
	if v == "" {
		return d
	}
	return v
}

// open builds the updater with its own signed ledger and alerting.
func open(ws, trustPath, bases string, getenv func(string) string) (*updater.Updater, func(), error) {
	state := filepath.Join(ws, "bases")
	// The instance key of the official mode is always trusted, so that
	// rollback works on bases taken from the official sources.
	local, _, err := app.LoadOrCreateKey(filepath.Join(state, "keys", "official.key"))
	if err != nil {
		return nil, nil, err
	}
	trusted := updater.LocalTrust(local)
	if trustPath != "" {
		raw, err := os.ReadFile(trustPath) // #nosec G304 G703 -- chosen by the administrator
		if err != nil {
			return nil, nil, err
		}
		pub, err := threatintel.ParseTrusted(raw)
		if err != nil {
			return nil, nil, err
		}
		for id, k := range pub {
			if id == updater.LocalKeyID {
				return nil, nil, errors.New("the trust file must not use the reserved key id " + updater.LocalKeyID)
			}
			trusted[id] = k
		}
	}
	priv, _, err := app.LoadOrCreateKey(filepath.Join(state, "keys", "updater.key"))
	if err != nil {
		return nil, nil, err
	}
	signer, err := audit.NewEd25519Signer(priv)
	if err != nil {
		return nil, nil, err
	}
	led, err := audit.OpenFileLedger(filepath.Join(state, "ledger"), audit.Options{Signer: signer})
	if err != nil {
		return nil, nil, err
	}
	journal := func(ctx context.Context, kind string, data map[string]string) error {
		if _, err := led.Append(ctx, audit.Event{Time: time.Now().UTC(), Actor: "ghost-updater", Kind: "updater." + kind,
			RequestID: "updater-" + time.Now().UTC().Format("20060102T150405.000000000Z"), Data: data}); err != nil {
			return err
		}
		_, err := led.Checkpoint(ctx)
		return err
	}
	chans, err := notify.ChannelsFromEnv(getenv, time.Now)
	if err != nil {
		_ = led.Close()
		return nil, nil, err
	}
	var list []string
	for _, b := range strings.Split(bases, ",") {
		if b = strings.TrimSpace(b); b != "" {
			list = append(list, b)
		}
	}
	u, err := updater.New(updater.Config{StateDir: state, InstallDir: filepath.Join(ws, "pkgdb"), Trusted: trusted, Bases: list,
		Journal: journal, Alerter: alerter{journal: journal, channels: chans}})
	if err != nil {
		_ = led.Close()
		return nil, nil, err
	}
	return u, func() { _ = led.Close() }, nil
}

// fetcher is the mirror, or a directory given as file://PATH (a local
// copy, or a test).
func fetcher(mirror string) (updater.Fetcher, error) {
	switch {
	case mirror == "":
		return nil, errors.New("no mirror (-mirror or " + EnvMirror + "); on an isolated network use \"import -dir\"")
	case strings.HasPrefix(mirror, "file://"):
		return updater.DirFetcher{Dir: strings.TrimPrefix(mirror, "file://")}, nil
	}
	return updater.NewHTTPFetcher(mirror)
}

// officialFetcher downloads from the publishers of the bases and seals
// with the instance key.
func officialFetcher(ws string) (updater.Fetcher, error) {
	key, _, err := app.LoadOrCreateKey(filepath.Join(ws, "bases", "keys", "official.key"))
	if err != nil {
		return nil, err
	}
	return updater.NewOfficialFetcher(filepath.Join(ws, "pkgdb"), key), nil
}

// alerter journals then notifies.
type alerter struct {
	journal  updater.Journal
	channels map[string]notify.Channel
}

func (a alerter) Alert(ctx context.Context, al updater.Alert) error {
	if err := a.journal(ctx, "alert", map[string]string{"severity": al.Severity, "kind": al.Kind, "base": al.Base, "title": al.Title}); err != nil {
		return err
	}
	m := notify.Message{Alert: "updater-" + al.Kind + "-" + al.Base + "-" + al.At.Format("20060102T150405Z"), Rule: "updater." + al.Kind,
		Title: al.Title, Severity: al.Severity, Count: 1, FirstSeen: al.At, LastSeen: al.At,
		Explain: notify.Plain{What: al.Title,
			Consequence: "Les résultats de GHOST peuvent manquer des faiblesses récentes tant que la base n'est pas à jour ; la version précédente reste en service.",
			Action:      "Consulter le journal du service ghost-updater et la vue Bases et mises à jour ; vérifier l'accès au miroir ou utiliser un support amovible.",
			Urgency:     "dans la journée"}}
	var errs []error
	for _, ch := range a.channels {
		if err := ch.Send(ctx, m); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// seal signs a base file for publication (publisher side, offline).
func seal(base, in, keyPath, keyID, source, out string, classical bool, stdout, stderr io.Writer) int {
	if base == "" || in == "" || keyPath == "" || keyID == "" || out == "" {
		fmt.Fprintln(stderr, "usage: ghost-updater seal -base NAME -in FILE -key KEY -key-id ID [-source S] -out FILE")
		return 2
	}
	fail := func(err error) int { fmt.Fprintln(stderr, "error:", err); return 1 }
	payload, err := os.ReadFile(in) // #nosec G304 G703 -- chosen by the publisher
	if err != nil {
		return fail(err)
	}
	// A missing key is an error, never created here: the publisher's key
	// is made once, on the signing machine.
	if _, err := os.Stat(keyPath); err != nil { // #nosec G703 -- chosen by the publisher
		return fail(errors.New("no signing key at " + keyPath))
	}
	priv, _, err := app.LoadOrCreateKey(keyPath)
	if err != nil {
		return fail(err)
	}
	k, err := updater.KindOf(base, threatintel.Trusted{})
	if err != nil {
		return fail(err)
	}
	if base != "intel" { // the pack is verified with its own trust file
		if _, err := k.Validate(payload); err != nil {
			return fail(fmt.Errorf("the base would be refused by GHOST: %w", err))
		}
	}
	now := time.Now().UTC()
	// Post-quantum by default: installations trust the hybrid key printed
	// by "pubkey"; classical only for those not yet migrated.
	var env updater.Envelope
	if classical {
		env, err = updater.Seal(base, now.Format("20060102T150405Z"), def(source, filepath.Base(in)), now, "", payload, keyID, priv)
	} else {
		var hk *pqsig.PrivateKey
		if hk, err = pqsig.FromEd25519(priv, updater.HybridLabel); err == nil {
			env, err = updater.SealHybrid(base, now.Format("20060102T150405Z"), def(source, filepath.Base(in)), now, "", payload, keyID, hk)
		}
	}
	if err != nil {
		return fail(err)
	}
	b, _ := json.Marshal(env)
	if err := os.WriteFile(out, b, 0o644); err != nil { // #nosec G306 G703 -- a signed public base, path chosen by the publisher
		return fail(err)
	}
	fmt.Fprintf(stdout, "%s %s signed (%d bytes, sha256 %s)\n", base, env.Version, env.Size, env.SHA256)
	return 0
}

func printJSON(w io.Writer, v any) int {
	b, _ := json.MarshalIndent(v, "", "  ")
	fmt.Fprintln(w, string(b))
	return 0
}
