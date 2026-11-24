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
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/apicu"
	"github.com/SamGhosted/SENTINEL/ghost/internal/audit"
	"github.com/SamGhosted/SENTINEL/ghost/internal/console"
)

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "usage: ghost-console init|user-add|serve ...")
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
	cert := fs.String("cert", "", "TLS certificate")
	key := fs.String("key", "", "TLS key")
	sock := fs.String("ghostd-sock", "", "ghostd socket (Blue Team, mandates, engines)")
	tsa := fs.String("tsa", "", "RFC 3161 time-stamping authority URL: reports are time-stamped (e.g. a qualified eIDAS authority)")
	if fs.Parse(args[1:]) != nil {
		return 2
	}
	fail := func(err error) int { fmt.Fprintln(stderr, "erreur :", err); return 1 }
	if *org == "" && args[0] != "user-add" {
		return fail(errors.New("-org requis"))
	}
	w, err := console.OpenWorkspace(*ws, *org)
	if err != nil {
		return fail(err)
	}
	defer w.Close()
	newUser := func(n, r string) int {
		if err := w.Journal("console", "user.add", map[string]string{"user": n, "role": r}); err != nil {
			return fail(err)
		}
		pw, uri, err := w.Accounts.Create(n, r)
		if err != nil {
			return fail(err)
		}
		fmt.Fprintf(stdout, "Utilisateur : %s (%s)\nMot de passe (affiché une seule fois) : %s\n", n, r, pw)
		fmt.Fprintf(stdout, "Double authentification : ajouter ce compte dans une application TOTP (Aegis, FreeOTP, Google Authenticator…)\n  %s\n", uri)
		return 0
	}
	switch args[0] {
	case "init":
		if *admin == "" {
			return fail(errors.New("-admin requis"))
		}
		pub, _ := w.ApicuPublicKey()
		p, _ := audit.MarshalPublicKeyPEM(pub)
		if err := os.WriteFile(filepath.Join(*ws, "keys", "apicu.pub.pem"), p, 0o644); err != nil { // #nosec G306 -- public key for the agents
			return fail(err)
		}
		fmt.Fprintf(stdout, "Espace de travail prêt : %s\nClé publique Apicu à installer sur les agents : %s (empreinte %s)\n",
			*ws, filepath.Join(*ws, "keys", "apicu.pub.pem"), apicu.KeyID(pub))
		return newUser(*admin, console.RoleAdmin)
	case "user-add":
		return newUser(*name, *role)
	case "serve":
		tc, err := tlsConfig(*ws, *cert, *key)
		if err != nil {
			return fail(err)
		}
		lg := log.New(stderr, "ghost-console: ", log.LstdFlags)
		srv := apicu.HardenedServer(*addr, console.New(console.Config{Workspace: w, Secure: true, DaemonSock: *sock, TSA: *tsa}), lg)
		srv.TLSConfig = tc
		if *agents != "" {
			hub := apicu.HardenedServer(*agents, w.Hub(), lg)
			hub.TLSConfig = tc.Clone()
			go func() { lg.Print(hub.ListenAndServeTLS("", "")) }()
			lg.Printf("hub Apicu pour les agents : https://%s", *agents)
		}
		lg.Printf("console : https://%s", *addr)
		return fail(srv.ListenAndServeTLS("", ""))
	}
	fmt.Fprintln(stderr, "usage: ghost-console init|user-add|serve ...")
	return 2
}

// tlsConfig loads the given certificate, or creates a self-signed one in
// the workspace (ECDSA P-256, standard library) for a first start.
func tlsConfig(ws, certPath, keyPath string) (*tls.Config, error) {
	if certPath == "" {
		certPath, keyPath = filepath.Join(ws, "keys", "console.crt"), filepath.Join(ws, "keys", "console-tls.key")
		if _, err := os.Stat(certPath); errors.Is(err, os.ErrNotExist) {
			if err := selfSigned(certPath, keyPath); err != nil {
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

func selfSigned(certPath, keyPath string) error {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	host, _ := os.Hostname()
	tpl := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: "GHOST console"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().AddDate(1, 0, 0),
		DNSNames: []string{"localhost", host}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		return err
	}
	kb, err := x509.MarshalECPrivateKey(k)
	if err != nil {
		return err
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kb}), 0o600); err != nil {
		return err
	}
	return os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644) // #nosec G306 -- certificate
}

var _ = http.StatusOK
