// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

// Command ghost-console is GHOST's unified console (docs/ghost/CONSOLE.md).
//
//	ghost-console init     -workspace DIR -org "Client" -admin NAME
//	ghost-console user-add -workspace DIR -name NAME -role admin|analyste|lecteur
//	ghost-console serve    -workspace DIR -org "Client" [-addr 127.0.0.1:8770] [-agents-addr :8443]
//	                       [-cert C -key K] [-ghostd-sock SOCK]
//
// The console is served over HTTPS (a self-signed certificate is created
// in the workspace when none is given). -agents-addr opens the Apicu hub
// for the agents, HTTPS only, separately from the console itself.
package main

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"github.com/SamGhosted/SENTINEL/ghost/internal/pqsig"
	"image/png"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/pquerna/otp"

	"github.com/SamGhosted/SENTINEL/ghost/internal/apicu"
	"github.com/SamGhosted/SENTINEL/ghost/internal/app"
	"github.com/SamGhosted/SENTINEL/ghost/internal/audit"
	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/notify"
	"github.com/SamGhosted/SENTINEL/ghost/internal/console"
	"github.com/SamGhosted/SENTINEL/ghost/internal/ransomready"
	"github.com/SamGhosted/SENTINEL/ghost/internal/remediation"
	"github.com/SamGhosted/SENTINEL/ghost/internal/selfguard"
	"github.com/SamGhosted/SENTINEL/ghost/internal/sso"
)

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "usage: ghost-console init|user-add|invite|instance-user-add|break-glass|serve|demo|manifest ...")
		return 2
	}
	fs := flag.NewFlagSet(args[0], flag.ContinueOnError)
	fs.SetOutput(stderr)
	ws := fs.String("workspace", "/var/lib/ghost/console", "workspace directory")
	org := fs.String("org", "", "organisation (client) name")
	admin := fs.String("admin", "", "first administrator (init)")
	name := fs.String("name", "", "user name (user-add)")
	role := fs.String("role", console.RoleAnalyst, "role (user-add)")
	addr := fs.String("addr", "127.0.0.1:8770", "console address")
	agents := fs.String("agents-addr", "", "Apicu hub address for the agents (optional)")
	agentsURL := fs.String("agents-url", "", "public URL of the agents' server, shown in the agent installation command (default https://AGENTS-ADDR)")
	agentBlueURL := fs.String("agent-blue-url", "", "GHOST Blue agent connector given to enrolled agents, e.g. https://ghost.example:6515/v1/agent/events (A9)")
	agentBlueCA := fs.String("agent-blue-ca", "", "file of the authority of the agent connector's certificate, given to enrolled agents")
	cert := fs.String("cert", "", "TLS certificate")
	key := fs.String("key", "", "TLS key")
	sock := fs.String("ghostd-sock", "", "ghostd socket (Blue Team, mandates, engines)")
	invite := fs.Bool("invite", false, "give a first-access link instead of a password and a TOTP key (init, user-add, invite): the person chooses the password and scans the QR code in the browser")
	qr := fs.String("qr", "", "also write the two-factor QR code as a PNG `file` (init, user-add); delete it once scanned")
	tsa := fs.String("tsa", "", "RFC 3161 time-stamping authority URL: reports are time-stamped (e.g. a qualified eIDAS authority)")
	bin := fs.String("bin", "/usr/local/bin", "directory of the GHOST programs the console actions run (E1); empty: actions disabled")
	ghostdData := fs.String("ghostd-data", "/var/lib/ghost", "ghostd's data directory, used by the console actions")
	useApicu := fs.Bool("apicu", true, "serve the console through Apicu (firewall and WAF in front of it, E7); -apicu=false to serve it directly")
	instAddr := fs.String("instance-addr", "", "instance administration console address (E7), e.g. 127.0.0.1:8771; empty: closed")
	instAllow := fs.String("instance-allow", "127.0.0.1/32,::1/128", "addresses allowed on the instance console, comma-separated networks")
	manifest := fs.String("manifest", "", "signed release manifest (ghost.manifest.v1) to check the programs against")
	manifestKey := fs.String("manifest-key", "", "release public key (PEM) of the manifest")
	ghostdLedger := fs.String("ghostd-ledger", "", "ghostd's ledger directory, verified continuously by the instance console")
	ghostdKey := fs.String("ghostd-key", "", "ghostd's ledger public key (PEM)")
	hours := fs.String("work-hours", "", "usual working hours, e.g. 8-19: a console login outside them raises an alert")
	signKey := fs.String("sign-key", "", "release signing key (manifest)")
	version := fs.String("version", "", "version (manifest)")
	out := fs.String("out", "", "output file (manifest)")
	waRPID := fs.String("webauthn-rpid", "", "physical keys and passkeys (E18): the console's host name, e.g. ghost.labo")
	waOrigins := fs.String("webauthn-origins", "", "allowed origins, comma-separated, e.g. https://ghost.labo:8770")
	requireKey := fs.Bool("require-admin-key", false, "administrators must log in with a physical key (break-glass account excepted)")
	ssoMap := fs.String("sso-map", "", "directory groups to roles: JSON list of {group, role}")
	oidcIssuer := fs.String("oidc-issuer", "", "OpenID Connect issuer (https)")
	oidcClient := fs.String("oidc-client", "", "OpenID Connect client ID")
	oidcSecret := fs.String("oidc-secret-file", "", "file holding the OIDC client secret (from the vault, never in Git)")
	oidcName := fs.String("oidc-name", "Annuaire", "name shown for the OIDC provider")
	samlMeta := fs.String("saml-idp-metadata", "", "SAML identity provider metadata (XML file)")
	samlKey := fs.String("saml-key", "", "SAML service provider key (PEM)")
	samlCert := fs.String("saml-cert", "", "SAML service provider certificate (PEM)")
	publicURL := fs.String("public-url", "", "console URL seen by the browsers, e.g. https://ghost.labo:8770 (SSO callbacks)")
	if fs.Parse(args[1:]) != nil {
		return 2
	}
	fail := func(err error) int { fmt.Fprintln(stderr, "erreur :", err); return 1 }
	if args[0] == "manifest" {
		return manifestCmd(*signKey, *version, *out, fs.Args(), stdout, fail)
	}
	// A7: the demonstration workspace stays apart from real data. "demo"
	// builds it only in an empty directory; no other command opens it.
	if args[0] == "demo" {
		wsSet := false
		fs.Visit(func(f *flag.Flag) { wsSet = wsSet || f.Name == "workspace" })
		if !wsSet {
			*ws = filepath.Join(os.TempDir(), "ghost-console-demo")
		}
		*org = console.DemoOrg
		if err := console.PrepareDemo(*ws, time.Now()); err != nil {
			return fail(err)
		}
	} else if console.IsDemo(*ws) {
		return fail(errors.New("espace de démonstration : seule la commande « demo » l'ouvre (données fictives, tenues à part)"))
	}
	if *org == "" && args[0] != "user-add" && args[0] != "invite" && args[0] != "instance-user-add" {
		return fail(errors.New("-org requis"))
	}
	w, err := console.OpenWorkspace(*ws, *org)
	if err != nil {
		return fail(err)
	}
	defer w.Close()
	var accounts = w.Accounts
	inviteUser := func(n, r string, reset bool) int {
		op := "user.invite"
		if reset {
			op = "user.reset.invite"
		}
		if err := w.Journal("console", op, map[string]string{"user": n, "role": r}); err != nil {
			return fail(err)
		}
		tok, err := accounts.Invite(n, r, reset, time.Now())
		if err != nil {
			return fail(err)
		}
		fmt.Fprintf(stdout, "Utilisateur : %s\nLien de premier accès (une seule fois, valable %d h) :\n", n, int(console.InviteValidity.Hours()))
		if *publicURL != "" {
			fmt.Fprintf(stdout, "  %s/#premier-acces/%s\n", strings.TrimRight(*publicURL, "/"), tok)
		} else {
			fmt.Fprintf(stdout, "  https://ADRESSE-DE-LA-CONSOLE/#premier-acces/%s\n", tok)
		}
		return 0
	}
	newUser := func(n, r string) int {
		if *invite {
			return inviteUser(n, r, false)
		}
		if *qr != "" {
			// Checked before the account exists: a refused QR file must not
			// leave an account whose secret was never shown in full.
			if _, err := os.Lstat(*qr); err == nil { // #nosec G703 -- file named by the operator on the command line or in the configuration
				return fail(fmt.Errorf("%s existe déjà : choisir un autre fichier pour le QR code", *qr))
			}
		}
		if err := w.Journal("console", "user.add", map[string]string{"user": n, "role": r}); err != nil {
			return fail(err)
		}
		pw, uri, err := accounts.Create(n, r)
		if err != nil {
			return fail(err)
		}
		fmt.Fprintf(stdout, "Utilisateur : %s (%s)\nMot de passe (affiché une seule fois) : %s\n", n, r, pw)
		key, err := otp.NewKeyFromURL(uri)
		if err != nil {
			return fail(err)
		}
		fmt.Fprintf(stdout, "Double authentification : ajouter ce compte dans une application TOTP (Aegis, FreeOTP, Google Authenticator…)\n")
		fmt.Fprintf(stdout, "  saisie manuelle : compte « GHOST %s », clé %s, type « basée sur l'heure » (30 s, 6 chiffres)\n", n, groupSecret(key.Secret()))
		fmt.Fprintf(stdout, "  lien : %s\n", uri)
		if *qr != "" {
			if err := writeQR(key, *qr); err != nil {
				return fail(err)
			}
			fmt.Fprintf(stdout, "  QR code : %s (à scanner puis supprimer)\n", *qr)
		}
		return 0
	}
	switch args[0] {
	case "init":
		if *admin == "" {
			return fail(errors.New("-admin requis"))
		}
		pub, _ := w.ApicuPublicKey()
		p, _ := audit.MarshalPublicKeyPEM(pub)
		if err := os.WriteFile(filepath.Join(*ws, "keys", "apicu.pub.pem"), p, 0o644); err != nil { // #nosec G306 G703 -- public key for the agents
			return fail(err)
		}
		fmt.Fprintf(stdout, "Espace de travail prêt : %s\nClé publique Apicu à installer sur les agents : %s (empreinte %s)\n",
			*ws, filepath.Join(*ws, "keys", "apicu.pub.pem"), apicu.KeyID(pub))
		return newUser(*admin, console.RoleAdmin)
	case "user-add":
		if *role == console.RoleInstance {
			return fail(errors.New("un administrateur d'instance se crée avec instance-user-add"))
		}
		return newUser(*name, *role)
	case "instance-user-add":
		in, err := console.NewInstance(console.InstanceConfig{Workspace: w, Main: console.New(console.Config{Workspace: w})})
		if err != nil {
			return fail(err)
		}
		accounts = in.Accounts()
		return newUser(*name, console.RoleInstance)
	case "invite":
		// A new first-access link for an existing account (lost password
		// or phone, or the first link expired).
		return inviteUser(*name, "", true)
	case "break-glass":
		// E18: mark the local emergency account (used when the directory is
		// down): every login with it is journaled and alerted.
		if err := w.Accounts.SetBreakGlass(*name, true); err != nil {
			return fail(err)
		}
		if err := w.Journal("ghost-console", "account.breakglass", map[string]string{"user": *name}); err != nil {
			return fail(err)
		}
		fmt.Fprintf(stdout, "%s est le compte de secours : chaque connexion sera journalisée et signalée.\n", *name)
		return 0
	case "demo":
		fresh, err := console.FillDemo(w, time.Now())
		if err != nil {
			return fail(err)
		}
		fmt.Fprintf(stdout, "DÉMONSTRATION : espace %s, données fictives ; aucune action n'est exécutée, rien n'est envoyé.\n", *ws)
		if fresh {
			if code := newUser("demo", console.RoleAdmin); code != 0 {
				return code
			}
		} else {
			fmt.Fprintln(stdout, "Compte « demo » : identifiants affichés à la création de l'espace (pour repartir de zéro, supprimer le répertoire).")
		}
		tc, err := tlsConfig(*ws, *cert, *key, *addr)
		if err != nil {
			return fail(err)
		}
		lg := log.New(stderr, "ghost-console: ", log.LstdFlags)
		srv := apicu.HardenedServer(*addr, console.New(console.Config{Workspace: w, Secure: true}), lg)
		srv.TLSConfig = tc
		lg.Printf("console de DÉMONSTRATION : https://%s", *addr)
		return fail(srv.ListenAndServeTLS("", ""))
	case "serve":
		tc, err := tlsConfig(*ws, *cert, *key, *addr, *agents, *instAddr)
		if err != nil {
			return fail(err)
		}
		lg := log.New(stderr, "ghost-console: ", log.LstdFlags)
		watch := console.NewSelfWatch()
		watch.Alert = func(a console.SelfAlert) {
			_ = w.Journal("ghost", "self.alert", map[string]string{"kind": a.Kind, "ip": a.Address, "user": a.User, "what": a.What})
			lg.Printf("alerte : %s", a.What)
		}
		if *hours != "" {
			if _, err := fmt.Sscanf(*hours, "%d-%d", &watch.From, &watch.To); err != nil || watch.From < 0 || watch.To > 24 || watch.From >= watch.To {
				return fail(errors.New("-work-hours : de la forme 8-19"))
			}
		}
		// E9: the alert channels, shared by every watch below.
		chans, err := notify.ChannelsFromEnv(os.Getenv, time.Now)
		if err != nil {
			return fail(err)
		}
		// E14: the backup solutions read for the ransomware readiness.
		backups, err := ransomready.DriversFromEnv(os.Getenv)
		if err != nil {
			return fail(err)
		}
		// E18: directory login and physical keys.
		ssoc, err := ssoConfig(*ssoMap, *publicURL, *oidcName, *oidcIssuer, *oidcClient, *oidcSecret, *samlMeta, *samlKey, *samlCert)
		if err != nil {
			return fail(err)
		}
		agentsCfg := console.AgentsConfig{URL: *agentsURL, BlueURL: *agentBlueURL, BlueCA: *agentBlueCA}
		if *agents != "" {
			if agentsCfg.URL == "" {
				agentsCfg.URL = "https://" + *agents
			}
			if len(tc.Certificates) > 0 && len(tc.Certificates[0].Certificate) > 0 {
				sum := sha256.Sum256(tc.Certificates[0].Certificate[0])
				agentsCfg.CertSHA256 = hex.EncodeToString(sum[:])
			}
		}
		main := console.New(console.Config{Workspace: w, Secure: true, CertFile: *cert, Agents: agentsCfg, DaemonSock: *sock, TSA: *tsa, Watch: watch, BehindApicu: *useApicu, Assistant: assistant(*bin, *ghostdData), Channels: chans, Backups: backups,
			Keys: console.KeysConfig{RPID: *waRPID, Origins: splitComma(*waOrigins), RequireAdminKey: *requireKey}, SSO: ssoc})
		var front http.Handler = main
		if *useApicu {
			px, err := apicuFront(main, watch, lg, main.SignedIn)
			if err != nil {
				return fail(err)
			}
			front = px
			lg.Print("Apicu devant la console : politique de protection intégrée en vigueur")
		}
		// Home mode: the watcher gathers what the machine already sees
		// (docs/ghost/MAISON.md); idle while the mode is off.
		go w.HomeLoop(context.Background())
		srv := apicu.HardenedServer(*addr, front, lg)
		srv.TLSConfig = tc
		srv.ConnState = watch.ConnState("principale")
		if *agents != "" {
			// One server for the agents: Apicu's hub, and the enrollment of
			// GHOST agents (A9).
			amux := http.NewServeMux()
			amux.Handle("/v1/agent/enroll", w.EnrollHandler(agentsCfg))
			amux.Handle("/v1/agent/renew", w.RenewHandler(agentsCfg))
			amux.Handle("/v1/agent/posture", w.PostureHandler())
			amux.Handle("/", w.Hub())
			hub := apicu.HardenedServer(*agents, amux, lg)
			hub.TLSConfig = tc.Clone()
			// The renewal reads the agent's current certificate; it is
			// verified by RenewAgent, not by TLS (enrollment has none).
			hub.TLSConfig.ClientAuth = tls.RequestClientCert
			go func() { lg.Print(hub.ListenAndServeTLS("", "")) }()
			lg.Printf("hub Apicu pour les agents : https://%s", *agents)
			if agentsCfg.BlueURL != "" {
				if ca, err := w.AgentsCAFile(time.Now()); err == nil {
					lg.Printf("enrôlement des agents GHOST : empreinte du serveur %s ; autorité des agents à donner à ghostd (GHOST_BLUE_AGENT_TLS_CLIENT_CA) : %s ; liste de révocation (GHOST_BLUE_AGENT_REVOKED) : %s", agentsCfg.CertSHA256, ca, w.AgentRevocationsFile())
				}
			}
		}
		if *instAddr != "" {
			ic := console.InstanceConfig{Workspace: w, Main: main, Watch: watch, Secure: true, Manifest: *manifest}
			for _, p := range strings.Split(*instAllow, ",") {
				pr, err := netip.ParsePrefix(strings.TrimSpace(p))
				if err != nil {
					return fail(fmt.Errorf("-instance-allow : %w", err))
				}
				ic.Allow = append(ic.Allow, pr)
			}
			if *manifest != "" {
				k, err := readPub(*manifestKey)
				if err != nil {
					return fail(fmt.Errorf("-manifest-key : %w", err))
				}
				ic.ManifestKey = k
			}
			cpub, err := readPub(filepath.Join(*ws, "keys", "console.pub.pem"))
			if err != nil {
				return fail(err)
			}
			ic.Ledgers = append(ic.Ledgers, console.LedgerCheck{Name: "console", Dir: filepath.Join(*ws, "ledger"), Keys: []ed25519.PublicKey{cpub}})
			if *ghostdLedger != "" {
				gk, err := readPub(*ghostdKey)
				if err != nil {
					return fail(fmt.Errorf("-ghostd-key : %w", err))
				}
				ic.Ledgers = append(ic.Ledgers, console.LedgerCheck{Name: "ghostd", Dir: *ghostdLedger, Keys: []ed25519.PublicKey{gk}})
			}
			in, err := console.NewInstance(ic)
			if err != nil {
				return fail(err)
			}
			go in.Run(context.Background())
			isrv := apicu.HardenedServer(*instAddr, in, lg)
			isrv.TLSConfig = tc.Clone()
			isrv.ConnState = watch.ConnState("d'instance")
			go func() { lg.Print(isrv.ListenAndServeTLS("", "")) }()
			lg.Printf("console d'instance : https://%s (adresses autorisées : %s)", *instAddr, *instAllow)
		}
		// E10: corrections proven by the latest evaluations, reminders of
		// the due dates, ticket tool synchronised both ways.
		pol, err := remediationPolicy(os.Getenv)
		if err != nil {
			return fail(err)
		}
		w.RemediationPolicy = pol
		tickets, err := remediation.TicketsFromEnv(os.Getenv, time.Now)
		if err != nil {
			return fail(err)
		}
		// E9: reminders before each NIS2 deadline of the register.
		// E11: one snapshot an hour for the trends, and the monthly
		// management report (GHOST_MONTHLY_REPORT=off disables it).
		go w.WatchNIS2(context.Background(), chans, time.Now, func(err error) { lg.Printf("rappels NIS2 : %v", err) })
		go w.WatchRemediation(context.Background(), chans, tickets, time.Now, func(err error) { lg.Printf("corrections : %v", err) })
		go w.WatchReports(context.Background(), chans, os.Getenv("GHOST_MONTHLY_REPORT") != "off", time.Now, func(err error) { lg.Printf("rapports : %v", err) })
		// E13: the Internet surface of the proven assets, every 6 hours.
		go main.WatchSurface(context.Background(), chans, func(err error) { lg.Printf("surface : %v", err) })
		// E21: after each base installed by ghost-updater, reassess the
		// inventories offline and alert at once on a new KEV entry.
		go w.WatchBases(context.Background(), console.BasesAlerter{W: w, Channels: chans}, time.Now, func(err error) { lg.Printf("bases : %v", err) })
		lg.Printf("console : https://%s", *addr)
		return fail(srv.ListenAndServeTLS("", ""))
	}
	fmt.Fprintln(stderr, "usage: ghost-console init|user-add|invite|instance-user-add|break-glass|serve|demo|manifest ...")
	return 2
}

// apicuFront puts Apicu in front of the console (E7): the console listens
// on a private loopback port and Apicu's eight layers, with the built-in
// protective policy, filter every request before it.
// logSink writes every refusal to the service journal (journalctl), with
// its reference, then hands the event to the console's own watch.
type logSink struct {
	next apicu.Sink
	lg   *log.Logger
}

func (l logSink) Emit(e apicu.Event) {
	if e.Action == "blocked" {
		l.lg.Printf("apicu: requête refusée réf %s, %s %s %s, couche %d %s, règle %s (%s)", e.ID, e.Client, e.Method, e.Path, e.Level, e.Layer, e.Rule, e.Reason)
	}
	l.next.Emit(e)
}

func apicuFront(main http.Handler, watch *console.SelfWatch, lg *log.Logger, signedIn func(*http.Request) bool) (http.Handler, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	// Only requests that went through Apicu reach the console: the front
	// adds a per-process random token that the private listener requires
	// (a local account connecting to the loopback port directly would
	// otherwise bypass every layer and choose its X-Forwarded-For).
	var tb [32]byte
	if _, err := rand.Read(tb[:]); err != nil {
		return nil, err
	}
	frontToken := hex.EncodeToString(tb[:])
	guarded := frontGuard(main, frontToken)
	inner := &http.Server{Handler: guarded, ReadHeaderTimeout: 10 * time.Second, ErrorLog: lg}
	go func() { lg.Print(inner.Serve(ln)) }()
	bans := apicu.NewBans(100000)
	chain := apicu.NewChain(nil, nil, logSink{next: watch, lg: lg})
	chain.Escalate = &apicu.Escalation{Threshold: 20, Window: 10 * time.Minute, BanFor: 15 * time.Minute, Bans: bans}
	pol := apicu.DefaultPolicy("console", true)
	// The deposit of collector exports and findings sets carries security
	// content (configurations, commands) that the CRS reads as attacks:
	// its body is not inspected by the WAF; the endpoint stays behind the
	// session, the CSRF token and the analyst role, every other layer
	// still applies, and the body is parsed strictly by the console.
	// Some console URLs legitimately carry another URL given by IP
	// address: the settings (agent creation: protected service and hub)
	// and the directory login callback (its iss parameter names the
	// provider, RFC 9207, often an internal Keycloak by IP). There, and
	// only there, the CRS rules "URL with an IP address" (931100) and
	// "loopback or metadata address" (934110) are lifted: the console
	// never fetches those URLs, and every other rule still applies.
	pol.WAF.Exclusions = []string{
		`SecRule REQUEST_URI "@beginsWith /api/upload" "id:1001,phase:1,pass,nolog,ctl:requestBodyAccess=Off"`,
		// Source archives (Code source) and the reports of Apicu agents
		// (authenticated by their token) are binary or NDJSON: not
		// inspected, parsed strictly by the console.
		`SecRule REQUEST_URI "@beginsWith /api/code" "id:1003,phase:1,pass,nolog,ctl:requestBodyAccess=Off,ctl:ruleRemoveById=920420,ctl:ruleRemoveById=920180"`,
		`SecRule REQUEST_URI "@beginsWith /v1/apicu/" "id:1004,phase:1,pass,nolog,ctl:requestBodyAccess=Off,ctl:ruleRemoveById=920420,ctl:ruleRemoveById=920180"`,
		`SecRule REQUEST_URI "@rx ^/api/(actions/|apicu/|sso/)" "id:1002,phase:1,pass,nolog,ctl:ruleRemoveById=931100,ctl:ruleRemoveById=934110"`,
	}
	b, err := apicu.Build(pol, bans)
	if err != nil {
		return nil, err
	}
	chain.Swap(b.Layers, b.Conf)
	up, _ := url.Parse("http://" + ln.Addr().String())
	px, err := apicu.NewProxy(apicu.ProxyConfig{Upstream: up, MaxBody: 64 << 20, ErrorLog: lg}, chain)
	if err != nil {
		return nil, err
	}
	// A person signed in to the console is never locked out by an address
	// ban (a busy page polls the API): the ban of their address is lifted
	// and logged, while every request still goes through all the layers.
	unbanSignedIn := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if signedIn != nil && signedIn(r) {
			if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
				if ip, err := netip.ParseAddr(host); err == nil {
					if n := bans.Unban([]netip.Prefix{netip.PrefixFrom(ip.Unmap(), ip.Unmap().BitLen())}); n > 0 {
						lg.Printf("apicu: blocage de %s levé (session de la console valide)", ip)
					}
				}
			}
		}
		px.ServeHTTP(w, r)
	})
	return frontWith(unbanSignedIn, frontToken), nil
}

// frontGuard lets through only the requests carrying the front token.
func frontGuard(main http.Handler, token string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if subtle.ConstantTimeCompare([]byte(r.Header.Get(frontHeader)), []byte(token)) != 1 {
			http.Error(w, "accès direct refusé : passer par Apicu", http.StatusForbidden)
			return
		}
		r.Header.Del(frontHeader)
		main.ServeHTTP(w, r)
	})
}

// frontHeader carries the front token from Apicu to the private console.
const frontHeader = "X-Ghost-Front"

// frontWith drops any client-supplied front header, then sets the token.
func frontWith(next http.Handler, token string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Header.Del(frontHeader)
		r.Header.Set(frontHeader, token)
		next.ServeHTTP(w, r)
	})
}

func readPub(p string) (ed25519.PublicKey, error) {
	raw, err := os.ReadFile(p) // #nosec G304 G703 -- operator-given key file
	if err != nil {
		return nil, err
	}
	ks, err := audit.ParsePublicKeysPEM(raw)
	if err != nil || len(ks) == 0 {
		return nil, errors.New("clé publique PEM attendue")
	}
	return ks[0], nil
}

// manifestCmd signs the release manifest of the programs given.
func manifestCmd(keyPath, version, out string, files []string, stdout io.Writer, fail func(error) int) int {
	if keyPath == "" || version == "" || out == "" || len(files) == 0 {
		return fail(errors.New("usage : ghost-console manifest -sign-key CLÉ -version V -out manifest.json PROGRAMME [PROGRAMME ...]"))
	}
	priv, _, err := app.LoadOrCreateKey(keyPath)
	if err != nil {
		return fail(err)
	}
	hk, err := pqsig.FromEd25519(priv, "ghost.selfguard.mldsa65.v1")
	if err != nil {
		return fail(err)
	}
	m, err := selfguard.BuildHybrid(version, files, hk, time.Now())
	if err != nil {
		return fail(err)
	}
	b, _ := json.MarshalIndent(m, "", "  ")
	if err := os.WriteFile(out, b, 0o644); err != nil { // #nosec G306 G703 -- public manifest
		return fail(err)
	}
	pem := audit.MarshalHybridPublicKeyPEM(hk.Public())
	if err := os.WriteFile(out+".pub.pem", pem, 0o644); err != nil { // #nosec G306 G703 -- public key
		return fail(err)
	}
	fmt.Fprintf(stdout, "manifeste %s signé (%d programmes) ; clé publique : %s.pub.pem\n", version, len(m.Files), out)
	return 0
}

// tlsConfig loads the given certificate, or creates a self-signed one in
// the workspace. The self-signed certificate names the addresses the
// console and the hub listen on, so a browser or an agent reaching them by
// IP finds a matching name (lab correction C3); it is renewed when an
// address is added or when it is close to expiry.
func tlsConfig(ws, certPath, keyPath string, listen ...string) (*tls.Config, error) {
	if certPath == "" {
		certPath, keyPath = filepath.Join(ws, "keys", "console.crt"), filepath.Join(ws, "keys", "console-tls.key")
		names := listenNames(listen)
		if !selfSignedCovers(certPath, names, time.Now()) {
			if err := selfSigned(certPath, keyPath, names); err != nil {
				return nil, err
			}
		}
	}
	c, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		return nil, err
	}
	return apicu.ServerTLS([]tls.Certificate{c}), nil
}

// listenNames returns the hosts of listen addresses ("ip:port", "name:port"),
// without wildcard addresses, which name no host.
func listenNames(listen []string) []string {
	var out []string
	for _, a := range listen {
		h, _, err := net.SplitHostPort(a)
		if err != nil || h == "" {
			continue
		}
		if ip := net.ParseIP(h); ip != nil && ip.IsUnspecified() {
			continue
		}
		out = append(out, h)
	}
	return out
}

// selfSignedCovers reports whether the existing self-signed certificate is
// valid for at least 30 more days and names every host in names.
func selfSignedCovers(certPath string, names []string, now time.Time) bool {
	raw, err := os.ReadFile(certPath) // #nosec G304 G703 -- file named by the operator on the command line or in the configuration
	if err != nil {
		return false
	}
	b, _ := pem.Decode(raw)
	if b == nil {
		return false
	}
	c, err := x509.ParseCertificate(b.Bytes)
	if err != nil || now.Add(30*24*time.Hour).After(c.NotAfter) {
		return false
	}
	for _, n := range names {
		if c.VerifyHostname(n) != nil {
			return false
		}
	}
	return true
}

func selfSigned(certPath, keyPath string, names []string) error {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	host, _ := os.Hostname()
	dns, ips := []string{"localhost", host}, []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")}
	for _, n := range names {
		if ip := net.ParseIP(n); ip != nil {
			ips = append(ips, ip)
		} else {
			dns = append(dns, n)
		}
	}
	tpl := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: "GHOST console"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().AddDate(1, 0, 0),
		DNSNames: dns, IPAddresses: ips,
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		return err
	}
	kb, err := x509.MarshalECPrivateKey(k)
	if err != nil {
		return err
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kb}), 0o600); err != nil { // #nosec G703 -- file named by the operator on the command line or in the configuration
		return err
	}
	return os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644) // #nosec G306 G703 -- certificate
}

// groupSecret splits the base32 secret in groups of four for manual entry;
// authenticator apps ignore the spaces.
func groupSecret(s string) string {
	var b strings.Builder
	for i, r := range s {
		if i > 0 && i%4 == 0 {
			b.WriteByte(' ')
		}
		b.WriteRune(r)
	}
	return b.String()
}

// writeQR writes the enrolment QR code as a PNG image readable by the
// owner only: it carries the two-factor secret. A terminal rendering is
// not offered, it is often distorted by the font and unreadable (lab C2).
func writeQR(k *otp.Key, path string) error {
	img, err := k.Image(320, 320)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) // #nosec G304 G703 -- file named by the operator on the command line or in the configuration
	if err != nil {
		return err
	}
	if err := png.Encode(f, img); err != nil {
		_ = f.Close()
		_ = os.Remove(path) // #nosec G703 -- file named by the operator on the command line or in the configuration
		return err
	}
	return f.Close()
}

var _ = http.StatusOK

// assistant configures the console actions (E1): the fixed GHOST programs
// of -bin, run with ghostd's data directory.
func assistant(bin, data string) console.AssistantConfig {
	c := console.AssistantConfig{GhostdData: data}
	if bin != "" {
		c.Runner = console.ExecRunner{Bin: bin}
	}
	return c
}

// remediationPolicy reads the due delays of the corrections (E10) from the
// environment: GHOST_REMEDIATION_HIGH_DAYS, _MEDIUM_DAYS, _LOW_DAYS,
// _REMIND_DAYS (empty: 7, 30, 90 and 3).
func remediationPolicy(getenv func(string) string) (remediation.Policy, error) {
	var p remediation.Policy
	for _, f := range []struct {
		name string
		dst  *int
	}{{"HIGH", &p.HighDays}, {"MEDIUM", &p.MediumDays}, {"LOW", &p.LowDays}, {"REMIND", &p.RemindDays}} {
		v := getenv("GHOST_REMEDIATION_" + f.name + "_DAYS")
		if v == "" {
			continue
		}
		n, err := strconv.Atoi(v)
		if err != nil {
			return p, fmt.Errorf("GHOST_REMEDIATION_%s_DAYS: a number of days", f.name)
		}
		*f.dst = n
	}
	return p, p.Check()
}

func splitComma(s string) []string {
	var out []string
	for _, x := range strings.Split(s, ",") {
		if x = strings.TrimSpace(x); x != "" {
			out = append(out, x)
		}
	}
	return out
}

// ssoConfig builds the directory login from the options (E18).
func ssoConfig(mapPath, public, oidcName, issuer, client, secretFile, samlMeta, samlKey, samlCert string) (console.SSOConfig, error) {
	var c console.SSOConfig
	if issuer == "" && samlMeta == "" {
		return c, nil
	}
	if mapPath == "" || !strings.HasPrefix(public, "https://") {
		return c, errors.New("connexion par l'annuaire : -sso-map et -public-url (https) requis")
	}
	raw, err := os.ReadFile(mapPath) // #nosec G304 G703 -- operator-given file
	if err != nil {
		return c, err
	}
	if err := json.Unmarshal(raw, &c.Mappings); err != nil {
		return c, fmt.Errorf("-sso-map : %w", err)
	}
	if err := c.Mappings.Check(); err != nil {
		return c, err
	}
	public = strings.TrimRight(public, "/")
	if issuer != "" {
		secret := ""
		if secretFile != "" {
			b, err := os.ReadFile(secretFile) // #nosec G304 G703 -- secret file from the vault
			if err != nil {
				return c, err
			}
			secret = strings.TrimSpace(string(b))
		}
		p, err := sso.NewOIDC(context.Background(), sso.OIDCConfig{Name: oidcName, Issuer: issuer, ClientID: client, ClientSecret: secret, RedirectURL: public + "/api/sso/callback"})
		if err != nil {
			return c, err
		}
		c.Providers = append(c.Providers, p)
	}
	if samlMeta != "" {
		md, err := os.ReadFile(samlMeta) // #nosec G304 G703 -- operator-given file
		if err != nil {
			return c, err
		}
		kp, err := tls.LoadX509KeyPair(samlCert, samlKey)
		if err != nil {
			return c, fmt.Errorf("SAML : clé et certificat : %w", err)
		}
		cert, err := x509.ParseCertificate(kp.Certificate[0])
		if err != nil {
			return c, err
		}
		signer, ok := kp.PrivateKey.(crypto.Signer)
		if !ok {
			return c, errors.New("SAML : clé non utilisable pour signer")
		}
		p, err := sso.NewSAML(sso.SAMLConfig{Name: "SAML", EntityID: public + "/api/sso/saml/metadata", ACSURL: public + "/api/sso/saml/acs", IDPMetadata: md, Key: signer, Certificate: cert})
		if err != nil {
			return c, err
		}
		c.Providers = append(c.Providers, p)
	}
	return c, nil
}
