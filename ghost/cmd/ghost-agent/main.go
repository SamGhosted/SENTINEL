// Command ghost-agent is the GHOST agent's antivirus-like function
// (evolution E8, docs/ghost/AGENT-ANALYSE.md), for Linux and Windows.
//
//	ghost-agent scan     -config agent.json PATH...      on-demand scan
//	ghost-agent run      -config agent.json              watched folders, integrity, scheduled scan, orders
//	ghost-agent baseline -config agent.json              record the integrity baseline
//	ghost-agent check    -config agent.json              compare to the baseline now
//	ghost-agent pack     -config agent.json -in PACK.json      install a signed signature update
//	ghost-agent order    -config agent.json -in ORDER.json     execute an approved order (quarantine, restore)
//	ghost-agent sign-pack  -key KEY -version N -rules R.yar[,..] [-hashes H.txt] -out PACK.json   (console side)
//	ghost-agent sign-order -key KEY -agent ID -action quarantine|restore -path P [-sha256 H] [-quarantine Q]
//	                       -alert A -requester R -approvers A1,A2 -out ORDER.json                (console side, after the Blue approval)
//
// Detections and integrity changes go to the Blue Team's syslog input;
// every pack install, detection, baseline and order is written to the
// agent's local signed ledger first.
package main

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/app"
	"github.com/SamGhosted/SENTINEL/ghost/internal/audit"
	"github.com/SamGhosted/SENTINEL/ghost/internal/av"
)

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "usage: ghost-agent scan|run|baseline|check|pack|order|sign-pack|sign-order ...")
		return 2
	}
	sub := args[0]
	fs := flag.NewFlagSet(sub, flag.ContinueOnError)
	fs.SetOutput(stderr)
	cfgPath := fs.String("config", "/etc/ghost-agent/agent.json", "agent configuration")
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
	approvers := fs.String("approvers", "", "two approvers other than the requester (order)")
	if fs.Parse(args[1:]) != nil {
		return 2
	}
	fail := func(err error) int { fmt.Fprintln(stderr, "erreur :", err); return 1 }
	switch sub {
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
			b, err := os.ReadFile(f) // #nosec G304 -- operator-given rule file
			if err != nil {
				return fail(err)
			}
			p.Rules = append(p.Rules, string(b))
			p.Sources = append(p.Sources, filepath.Base(f))
		}
		if *hashes != "" {
			b, err := os.ReadFile(*hashes) // #nosec G304 -- operator-given file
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
	case "sign-order":
		priv, err := loadKey(*key)
		if err != nil {
			return fail(err)
		}
		o := av.Order{ID: fmt.Sprintf("O-%d", time.Now().UnixNano()), Agent: *agentID, Action: *action, Path: *path, SHA256: strings.ToLower(*sha), Quarantine: *quar,
			Alert: *alert, Requester: *requester, Expires: time.Now().Add(24 * time.Hour).UTC().Format(time.RFC3339)}
		for _, a := range strings.Split(*approvers, ",") {
			if a = strings.TrimSpace(a); a != "" {
				o.Approvals = append(o.Approvals, av.Approval{Approver: a, At: time.Now().UTC().Format(time.RFC3339)})
			}
		}
		return writeJSON(*out, av.SignOrder(o, priv), stdout, fail)
	}
	raw, err := os.ReadFile(*cfgPath) // #nosec G304 -- operator-given configuration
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
	a := &av.Agent{Cfg: cfg, Keys: keys, Journal: led, Log: func(s string) { lg.Print(s) }}
	if cfg.SyslogAddr != "" {
		host, _ := os.Hostname()
		sl := av.Syslog{Network: cfg.SyslogNetwork, Addr: cfg.SyslogAddr, Host: host}
		if sl.Network == "" {
			sl.Network = "tcp"
		}
		a.Send = sl.Send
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
		r := a.ScanNow(ctx, fs.Args())
		fmt.Fprintf(stdout, "%d fichier(s) analysé(s), %d détection(s)\n", r.Files, len(r.Detections))
		for _, d := range r.Detections {
			fmt.Fprintf(stdout, "  %s : %s (%s, sha256 %s)\n", d.Path, d.Name, d.Kind, d.SHA256)
		}
		if len(r.Detections) > 0 {
			return 3
		}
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
		if err != nil {
			return fail(err)
		}
		for _, c := range ch {
			fmt.Fprintf(stdout, "  %s : %s\n", c.What, c.Path)
		}
		fmt.Fprintf(stdout, "%d changement(s)\n", len(ch))
		return 0
	case "pack", "order":
		b, err := os.ReadFile(*in) // #nosec G304 -- operator-given file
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
		ctx, stop := signal.NotifyContext(ctx, syscall.SIGINT, syscall.SIGTERM)
		defer stop()
		lg.Printf("agent %s en service : dossiers surveillés %s, intégrité %s, analyse complète toutes les %d h", cfg.ID, strings.Join(cfg.Watch, ","), strings.Join(cfg.FIM, ","), cfg.ScanEveryHours)
		a.Run(ctx)
		return 0
	}
	return fail(errors.New("sous-commande inconnue : " + sub))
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
	if err := os.WriteFile(path, b, 0o644); err != nil { // #nosec G306 -- signed public pack or order
		return fail(err)
	}
	return 0
}
