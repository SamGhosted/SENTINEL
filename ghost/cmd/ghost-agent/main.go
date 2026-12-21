// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

// Command ghost-agent is the GHOST agent's antivirus-like function
// (evolution E8, docs/ghost/AGENT-ANALYSE.md), for Linux and Windows.
//
//	ghost-agent scan     -config agent.json PATH...      on-demand scan
//	ghost-agent run      -config agent.json              watched folders, integrity, scheduled scan, orders
//	ghost-agent baseline -config agent.json              record the integrity baseline
//	ghost-agent check    -config agent.json              compare to the baseline now
//	ghost-agent status   -config agent.json              queue, losses and health (A1)
//	ghost-agent posture  -config agent.json              protection state of this computer, sent to the console (home mode)
//	ghost-agent corriger -config agent.json antivirus|pare-feu|bureau-a-distance   fix run by the owner here (Windows)
//	ghost-agent enroll   -url https://console:8771 -pin SHA256 -token T [-config agent.json]   enrollment (A9)
//	ghost-agent install|uninstall|start|stop [-config agent.json]   Windows service (A9)
//	ghost-agent pack     -config agent.json -in PACK.json      install a signed signature update
//	ghost-agent order    -config agent.json -in ORDER.json     execute an approved order (quarantine, restore)
//	ghost-agent sign-pack  -key KEY -version N -rules R.yar[,..] [-hashes H.txt] -out PACK.json   (console side)
//	ghost-agent approvers -config agent.json -in APPROVERS.json   install a signed list of approval keys (A2)
//
// Console and approver side (A2): an order is drafted, each approver signs
// it with their own key, then the console signs the approved order. The
// agent verifies every signature itself against the signed approver list.
//
//	ghost-agent sign-approvers -key KEY -version N -in LIST.json -out APPROVERS.json
//	ghost-agent order-draft -agent ID -action quarantine|restore -path P [-sha256 H] [-quarantine Q]
//	                        -alert A -mandate M -requester R [-ttl 24h] -out DRAFT.json
//	ghost-agent approve     -in DRAFT.json -as NAME -role provider|client -key-id ID -signing-key FILE [-ttl 24h] -out DRAFT.json
//	ghost-agent sign-order  -key KEY -in DRAFT.json -out ORDER.json
//
// Detections and integrity changes are written to the agent's local signed
// ledger first, then to its durable outbox, from which they are delivered
// to GHOST Blue: preferably to its agent connector (HTTPS, mutual TLS,
// acknowledged by the collector), else to its syslog input. Nothing leaves
// the agent without its trace; nothing is lost without being counted.
package main

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"github.com/SamGhosted/SENTINEL/ghost/internal/agentupdate"
	"io"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/app"
	"github.com/SamGhosted/SENTINEL/ghost/internal/audit"
	"github.com/SamGhosted/SENTINEL/ghost/internal/av"
	"github.com/SamGhosted/SENTINEL/ghost/internal/homeagent"
)

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

func run(args []string, stdout, stderr io.Writer) int {
	//lint:ignore SA1012 nil selects SIGINT/SIGTERM handling (see runWithContext)
	return runWithContext(nil, args, stdout, stderr)
}

// runWithContext runs a subcommand. ctx, when not nil, ends "run" (the
// Windows service stops the agent this way); nil: SIGINT or SIGTERM.
func runWithContext(svcCtx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "usage: ghost-agent enroll|renew|update|scan|run|posture|corriger|baseline|check|status|pack|order|approvers|sign-pack|sign-approvers|order-draft|approve|sign-order ...")
		return 2
	}
	sub := args[0]
	fs := flag.NewFlagSet(sub, flag.ContinueOnError)
	fs.SetOutput(stderr)
	cfgPath := fs.String("config", defaultConfigPath(), "agent configuration")
	in := fs.String("in", "", "pack or order file")
	key := fs.String("key", "", "signing key (console side)")
	version := fs.Int64("version", 0, "pack version (strictly increasing)")
	rules := fs.String("rules", "", "YARA rule files, comma-separated")
	hashes := fs.String("hashes", "", "file of known malicious digests: \"sha256 name\" per line")
	out := fs.String("out", "", "output file")
	agentID := fs.String("agent", "", "agent ID (order)")
	action := fs.String("action", "quarantine", "quarantine or restore (order)")
	path := fs.String("path", "", "file (order)")
	sha := fs.String("sha256", "", "file digest from the alert (order)")
	quar := fs.String("quarantine", "", "quarantine ID (restore)")
	alert := fs.String("alert", "", "Blue alert ID (order)")
	requester := fs.String("requester", "", "who requested the response (order)")
	mandate := fs.String("mandate", "", "mandate of the response (order)")
	as := fs.String("as", "", "approver's name (approve)")
	role := fs.String("role", "", "approver's role: provider or client (approve)")
	keyID := fs.String("key-id", "", "approver's key identifier (approve)")
	signingKey := fs.String("signing-key", "", "approver's private key file, base64 Ed25519 as for ghostd approval sign (approve)")
	ttl := fs.Duration("ttl", 24*time.Hour, "validity of the order or of the approval")
	enrollURL := fs.String("url", "", "console agents' server, https://host:port (enroll)")
	enrollPin := fs.String("pin", "", "SHA-256 fingerprint of its certificate, given by the console (enroll)")
	enrollToken := fs.String("token", "", "one-time token given by the console (enroll)")
	if fs.Parse(args[1:]) != nil {
		return 2
	}
	fail := func(err error) int { fmt.Fprintln(stderr, "erreur :", err); return 1 }
	switch sub {
	case "install", "uninstall", "start", "stop", "service":
		return serviceCommand(sub, *cfgPath, stdout, stderr)
	case "enroll":
		if err := enroll(*enrollURL, *enrollPin, *enrollToken, *cfgPath, stdout); err != nil {
			return fail(err)
		}
		return 0
	case "sign-pack":
		priv, err := loadKey(*key)
		if err != nil {
			return fail(err)
		}
		p := av.Pack{Version: *version, Issued: time.Now().UTC().Format(time.RFC3339), Hashes: map[string]string{}}
		for _, f := range strings.Split(*rules, ",") {
			if f = strings.TrimSpace(f); f == "" {
				continue
			}
			b, err := os.ReadFile(f) // #nosec G304 G703 -- operator-given rule file
			if err != nil {
				return fail(err)
			}
			p.Rules = append(p.Rules, string(b))
			p.Sources = append(p.Sources, filepath.Base(f))
		}
		if *hashes != "" {
			b, err := os.ReadFile(*hashes) // #nosec G304 G703 -- operator-given file
			if err != nil {
				return fail(err)
			}
			for _, ln := range strings.Split(string(b), "\n") {
				f := strings.Fields(ln)
				if len(f) >= 1 && len(f[0]) == 64 {
					name := "Known.Malicious"
					if len(f) > 1 {
						name = strings.Join(f[1:], " ")
					}
					p.Hashes[strings.ToLower(f[0])] = name
				}
			}
		}
		sp, err := av.SignPack(p, priv)
		if err != nil {
			return fail(err)
		}
		return writeJSON(*out, sp, stdout, fail)
	case "sign-approvers":
		priv, err := loadKey(*key)
		if err != nil {
			return fail(err)
		}
		b, err := os.ReadFile(*in) // #nosec G304 G703 -- operator-given file
		if err != nil {
			return fail(err)
		}
		var l av.Approvers
		if err := json.Unmarshal(b, &l); err != nil {
			return fail(err)
		}
		l.Version, l.Issued = *version, time.Now().UTC().Format(time.RFC3339)
		sl, err := av.SignApprovers(l, priv)
		if err != nil {
			return fail(err)
		}
		return writeJSON(*out, sl, stdout, fail)
	case "order-draft":
		o := av.NewOrderDraft(av.Order{Agent: *agentID, Action: *action, Path: *path, SHA256: strings.ToLower(*sha), Quarantine: *quar,
			Alert: *alert, Mandate: *mandate, Requester: *requester}, *ttl, time.Now())
		if o.Agent == "" || o.Mandate == "" || o.Requester == "" || o.Alert == "" {
			return fail(errors.New("-agent, -mandate, -requester et -alert sont requis"))
		}
		return writeJSON(*out, o, stdout, fail)
	case "approve", "sign-order":
		b, err := os.ReadFile(*in) // #nosec G304 G703 -- operator-given file
		if err != nil {
			return fail(err)
		}
		var o av.Order
		if err := json.Unmarshal(b, &o); err != nil || o.Format != av.OrderFormat {
			return fail(errors.New("brouillon d'ordre attendu (ghost-agent order-draft)"))
		}
		if sub == "sign-order" {
			priv, err := loadKey(*key)
			if err != nil {
				return fail(err)
			}
			return writeJSON(*out, av.SignOrder(o, priv), stdout, fail)
		}
		if *as == "" || *keyID == "" || *signingKey == "" || (*role != av.RoleProvider && *role != av.RoleClient) {
			return fail(errors.New("-as, -role (provider ou client), -key-id et -signing-key sont requis"))
		}
		kb, err := os.ReadFile(*signingKey) // #nosec G304 G703 -- the approver's own key file
		if err != nil {
			return fail(err)
		}
		pk, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(kb)))
		if err != nil || len(pk) != ed25519.PrivateKeySize {
			return fail(errors.New("la clé d'approbation doit être une clé privée Ed25519 en base64 (64 octets), comme pour ghostd approval sign"))
		}
		approved, err := av.Approve(o, *as, *role, *keyID, ed25519.PrivateKey(pk), time.Now().Add(*ttl), time.Now())
		if err != nil {
			return fail(err)
		}
		return writeJSON(*out, approved, stdout, fail)
	}
	raw, err := os.ReadFile(*cfgPath) // #nosec G304 G703 -- operator-given configuration
	if err != nil {
		return fail(err)
	}
	var cfg av.Config
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return fail(fmt.Errorf("%s: %w", *cfgPath, err))
	}
	cfg.Defaults()
	if cfg.ID == "" {
		return fail(errors.New("agent.json : id requis"))
	}
	if err := os.MkdirAll(cfg.StateDir, 0o700); err != nil {
		return fail(err)
	}
	if sub == "update" {
		if *in == "" || *out == "" {
			return fail(errors.New("usage : ghost-agent update -in PROGRAMME -out MANIFESTE (manifeste signé de la version)"))
		}
		return applyUpdate(*in, *out, cfg, stdout, fail)
	}
	if sub == "renew" {
		if _, err := renew(cfg.ConsoleURL, cfg.ConsolePin, cfg.AgentCert, cfg.AgentKey, true, time.Now()); err != nil {
			return fail(err)
		}
		fmt.Fprintln(stdout, "certificat de l'agent renouvelé")
		return 0
	}
	if sub == "status" {
		// Read only: the running agent holds the ledger and the outbox.
		st := av.Status{Agent: cfg.ID}
		if raw, err := os.ReadFile(filepath.Join(cfg.StateDir, "status.json")); err == nil {
			_ = json.Unmarshal(raw, &st)
		}
		c, err := av.ReadCounters(filepath.Join(cfg.StateDir, "outbox"))
		if err != nil {
			return fail(err)
		}
		st.Queue = c
		return writeJSON("", st, stdout, fail)
	}
	var keys []ed25519.PublicKey
	if cfg.Trusted != "" {
		kb, err := os.ReadFile(cfg.Trusted)
		if err != nil {
			return fail(err)
		}
		if keys, err = audit.ParsePublicKeysPEM(kb); err != nil {
			return fail(err)
		}
	}
	priv, _, err := app.LoadOrCreateKey(filepath.Join(cfg.StateDir, "journal.key"))
	if err != nil {
		return fail(err)
	}
	signer, err := audit.NewEd25519Signer(priv)
	if err != nil {
		return fail(err)
	}
	led, err := audit.OpenFileLedger(filepath.Join(cfg.StateDir, "ledger"), audit.Options{Signer: signer})
	if err != nil {
		return fail(fmt.Errorf("journal indisponible : %w", err))
	}
	defer func() { _, _ = led.Checkpoint(context.Background()); _ = led.Close() }()
	lg := log.New(stderr, "ghost-agent: ", log.LstdFlags)
	ob, err := av.OpenOutbox(filepath.Join(cfg.StateDir, "outbox"), cfg.QueueMax, cfg.QueueMaxMiB<<20)
	if err != nil {
		return fail(fmt.Errorf("file d'envoi indisponible : %w", err))
	}
	defer ob.Close()
	a := &av.Agent{Cfg: cfg, Keys: keys, Journal: led, Outbox: ob, Log: func(s string) { lg.Print(s) }}
	switch {
	case cfg.BlueURL != "":
		t, err := av.NewHTTPSTransport(cfg.BlueURL, cfg.BlueCA, cfg.AgentCert, cfg.AgentKey)
		if err != nil {
			return fail(err)
		}
		a.Transport = t
	case cfg.SyslogAddr != "":
		host, _ := os.Hostname()
		sl := av.Syslog{Network: cfg.SyslogNetwork, Addr: cfg.SyslogAddr, Host: host}
		if sl.Network == "" {
			sl.Network = "tcp"
		}
		a.Transport = av.SyslogTransport{Syslog: sl}
	}
	if c := ob.Counters(); c.Lost[av.LostQueueDamaged] > 0 {
		lg.Printf("ATTENTION : la file d'envoi était endommagée ; elle a été mise de côté (%s.damaged-*) et la perte est comptée", filepath.Join(cfg.StateDir, "outbox", "outbox.jsonl"))
	}
	if err := a.Load(); err != nil {
		return fail(err)
	}
	ctx := context.Background()
	switch sub {
	case "scan":
		if fs.NArg() == 0 {
			return fail(errors.New("chemins à analyser requis"))
		}
		r, rerr := a.ScanNow(ctx, fs.Args())
		fmt.Fprintf(stdout, "%d fichier(s) analysé(s), %d détection(s)\n", r.Files, len(r.Detections))
		for _, d := range r.Detections {
			fmt.Fprintf(stdout, "  %s : %s (%s, sha256 %s)\n", d.Path, d.Name, d.Kind, d.SHA256)
		}
		if rerr != nil {
			return fail(rerr)
		}
		flushOnce(ctx, a, stdout)
		if len(r.Detections) > 0 {
			return 3
		}
		return 0
	case "posture":
		p := homeagent.Collect(ctx)
		b, _ := json.MarshalIndent(p, "", "  ")
		fmt.Fprintln(stdout, string(b))
		if cfg.ConsoleURL != "" {
			if err := sendPosture(ctx, cfg); err != nil {
				return fail(err)
			}
			fmt.Fprintln(stdout, "état envoyé à la console")
		}
		return 0
	case "corriger":
		if fs.NArg() != 1 {
			return fail(errors.New("une correction : antivirus, pare-feu ou bureau-a-distance"))
		}
		if err := fixPosture(ctx, a, cfg, fs.Arg(0)); err != nil {
			return fail(err)
		}
		fmt.Fprintf(stdout, "fait : %s\n", homeagent.Fixes[fs.Arg(0)])
		return 0
	case "baseline":
		b, err := a.Baseline(ctx)
		if err != nil {
			return fail(err)
		}
		fmt.Fprintf(stdout, "référence d'intégrité : %d fichier(s)\n", len(b))
		return 0
	case "check":
		ch, err := a.CheckIntegrity(ctx)
		for _, c := range ch {
			fmt.Fprintf(stdout, "  %s : %s\n", c.What, c.Path)
		}
		if err != nil {
			return fail(err)
		}
		fmt.Fprintf(stdout, "%d changement(s)\n", len(ch))
		flushOnce(ctx, a, stdout)
		return 0
	case "status":
		st := a.Status()
		if raw, err := os.ReadFile(filepath.Join(cfg.StateDir, "status.json")); err == nil { // the running agent's health
			var saved av.Status
			if json.Unmarshal(raw, &saved) == nil {
				st.Health = saved.Health
			}
		}
		return writeJSON("", st, stdout, fail)
	case "approvers":
		b, err := os.ReadFile(*in) // #nosec G304 G703 -- operator-given file
		if err != nil {
			return fail(err)
		}
		l, err := a.InstallApprovers(ctx, b)
		if err != nil {
			return fail(err)
		}
		fmt.Fprintf(stdout, "liste des approbateurs version %d installée (%d clé(s), %d approbation(s) requise(s) dont %d client)\n", l.Version, len(l.Keys), l.MinApprovals, l.MinClient)
		return 0
	case "pack", "order":
		b, err := os.ReadFile(*in) // #nosec G304 G703 -- operator-given file
		if err != nil {
			return fail(err)
		}
		if sub == "pack" {
			p, err := a.InstallPack(ctx, b)
			if err != nil {
				return fail(err)
			}
			fmt.Fprintf(stdout, "signatures version %d installées (%d règles, %d empreintes)\n", p.Version, len(p.Rules), len(p.Hashes))
			return 0
		}
		msg, err := a.Execute(ctx, b)
		if err != nil {
			return fail(err)
		}
		fmt.Fprintln(stdout, msg)
		return 0
	case "run":
		if svcCtx != nil {
			ctx = svcCtx
		} else {
			var stop context.CancelFunc
			ctx, stop = signal.NotifyContext(ctx, syscall.SIGINT, syscall.SIGTERM)
			defer stop()
		}
		lg.Printf("agent %s en service : dossiers surveillés %s, intégrité %s, analyse complète toutes les %d h", cfg.ID, strings.Join(cfg.Watch, ","), strings.Join(cfg.FIM, ","), cfg.ScanEveryHours)
		if cfg.AgentCert != "" && cfg.ConsoleURL != "" {
			go renewLoop(ctx, cfg, lg)
			go postureLoop(ctx, cfg, lg)
		}
		// B7: a new version runs on trial until its first heartbeat is
		// delivered; it is rolled back when it keeps failing or hangs.
		if exe, err := os.Executable(); err == nil {
			o, p, err := agentupdate.Recover(exe, cfg.StateDir, agentVersion, time.Now())
			switch {
			case err != nil:
				lg.Printf("mise à jour : %v", err)
			case o == agentupdate.RolledBack:
				lg.Printf("mise à jour %s → %s annulée (non confirmée) : version précédente restaurée, redémarrage", p.From, p.To)
				return 1
			case o == agentupdate.Abandoned:
				lg.Printf("mise à jour %s → %s abandonnée : la version %s tourne", p.From, p.To, agentVersion)
			case o == agentupdate.Trial:
				lg.Printf("version %s à l'essai (démarrage %d/%d) jusqu'au premier battement de cœur", agentVersion, p.Starts, agentupdate.MaxStarts)
				go trialWatch(ctx, a, exe, cfg.StateDir, lg)
			}
		}
		a.Run(ctx)
		return 0
	}
	return fail(errors.New("sous-commande inconnue : " + sub))
}

// flushOnce delivers what a one-shot command queued; what cannot be
// delivered now stays in the outbox for the running agent.
func flushOnce(ctx context.Context, a *av.Agent, stdout io.Writer) {
	if a.Transport == nil {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	n, err := av.Flush(ctx, a.Outbox, a.Transport, 500)
	c := a.Outbox.Counters()
	if err != nil {
		fmt.Fprintf(stdout, "envoi vers GHOST Blue : %d envoyé(s), %d en attente (%v) ; l'agent en service les renverra\n", n, c.Pending, err)
		return
	}
	fmt.Fprintf(stdout, "envoi vers GHOST Blue : %d envoyé(s), %d en attente\n", n, c.Pending)
}

func loadKey(p string) (ed25519.PrivateKey, error) {
	if p == "" {
		return nil, errors.New("-key requis")
	}
	k, _, err := app.LoadOrCreateKey(p)
	return k, err
}

func writeJSON(path string, v any, stdout io.Writer, fail func(error) int) int {
	b, _ := json.MarshalIndent(v, "", "  ")
	if path == "" {
		_, _ = stdout.Write(append(b, '\n'))
		return 0
	}
	if err := os.WriteFile(path, b, 0o644); err != nil { // #nosec G306 G703 -- signed public pack or order
		return fail(err)
	}
	return 0
}

// renewLoop renews the agent's certificate when a third of its lifetime
// is left (checked every six hours, and at start).
func renewLoop(ctx context.Context, cfg av.Config, lg *log.Logger) {
	for {
		if done, err := renew(cfg.ConsoleURL, cfg.ConsolePin, cfg.AgentCert, cfg.AgentKey, false, time.Now()); err != nil {
			lg.Printf("renouvellement du certificat : %v", err)
		} else if done {
			lg.Print("certificat de l'agent renouvelé")
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(6 * time.Hour):
		}
	}
}

// agentVersion is the version an update is checked against.
var agentVersion = av.Version

// trialWatch confirms the new version once a heartbeat was delivered, and
// rolls it back when its deadline passes first (a version that hangs).
func trialWatch(ctx context.Context, a *av.Agent, exe, stateDir string, lg *log.Logger) {
	start := time.Now()
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(15 * time.Second):
		}
		if st := a.Status(); st.Health.LastSent.After(start) {
			if err := agentupdate.Confirm(stateDir); err != nil {
				lg.Printf("confirmation de la mise à jour : %v", err)
				continue
			}
			lg.Printf("version %s confirmée", agentVersion)
			return
		}
		if agentupdate.Due(stateDir, time.Now()) {
			if err := agentupdate.Rollback(exe, stateDir); err != nil {
				lg.Printf("retour arrière impossible : %v", err)
				return
			}
			lg.Print("version non confirmée à temps : version précédente restaurée, arrêt pour redémarrage")
			os.Exit(1)
		}
	}
}

// applyUpdate verifies a release with the console's trusted keys and
// installs it; the service manager then restarts the agent.
func applyUpdate(progPath, manifestPath string, cfg av.Config, stdout io.Writer, fail func(error) int) int {
	prog, err := os.ReadFile(progPath) // #nosec G304 G703 -- operator-given file
	if err != nil {
		return fail(err)
	}
	man, err := os.ReadFile(manifestPath) // #nosec G304 G703 -- operator-given file
	if err != nil {
		return fail(err)
	}
	kb, err := os.ReadFile(cfg.Trusted)
	if err != nil {
		return fail(fmt.Errorf("clés de confiance : %w", err))
	}
	keys, err := audit.ParsePublicKeysPEM(kb)
	if err != nil {
		return fail(err)
	}
	var trusted [][]byte
	for _, k := range keys {
		trusted = append(trusted, k)
	}
	r, err := agentupdate.Verify(man, trusted, prog)
	if err != nil {
		return fail(err)
	}
	if r.Platform != runtime.GOOS+"/"+runtime.GOARCH {
		return fail(fmt.Errorf("version pour %s, cet agent tourne sur %s/%s", r.Platform, runtime.GOOS, runtime.GOARCH))
	}
	exe, err := os.Executable()
	if err != nil {
		return fail(err)
	}
	if err := agentupdate.Apply(exe, prog, r, cfg.StateDir, agentVersion, time.Now(), 15*time.Minute); err != nil {
		return fail(err)
	}
	fmt.Fprintf(stdout, "version %s installée à l'essai ; redémarrer le service (retour arrière automatique sans battement de cœur sous 15 min)\n", r.Version)
	return 0
}
