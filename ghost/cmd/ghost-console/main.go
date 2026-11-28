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
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"image/png"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/pquerna/otp"

	"github.com/SamGhosted/SENTINEL/ghost/internal/apicu"
	"github.com/SamGhosted/SENTINEL/ghost/internal/audit"
	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/notify"
	"github.com/SamGhosted/SENTINEL/ghost/internal/console"
	"github.com/SamGhosted/SENTINEL/ghost/internal/sso"
)

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "usage: ghost-console init|user-add|break-glass|serve ...")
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
	qr := fs.String("qr", "", "also write the two-factor QR code as a PNG `file` (init, user-add); delete it once scanned")
	tsa := fs.String("tsa", "", "RFC 3161 time-stamping authority URL: reports are time-stamped (e.g. a qualified eIDAS authority)")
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
	if *org == "" && args[0] != "user-add" {
		return fail(errors.New("-org requis"))
	}
	w, err := console.OpenWorkspace(*ws, *org)
	if err != nil {
		return fail(err)
	}
	defer w.Close()
	newUser := func(n, r string) int {
		if *qr != "" {
			// Checked before the account exists: a refused QR file must not
			// leave an account whose secret was never shown in full.
			if _, err := os.Lstat(*qr); err == nil {
				return fail(fmt.Errorf("%s existe déjà : choisir un autre fichier pour le QR code", *qr))
			}
		}
		if err := w.Journal("console", "user.add", map[string]string{"user": n, "role": r}); err != nil {
			return fail(err)
		}
		pw, uri, err := w.Accounts.Create(n, r)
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
		if err := os.WriteFile(filepath.Join(*ws, "keys", "apicu.pub.pem"), p, 0o644); err != nil { // #nosec G306 -- public key for the agents
			return fail(err)
		}
		fmt.Fprintf(stdout, "Espace de travail prêt : %s\nClé publique Apicu à installer sur les agents : %s (empreinte %s)\n",
			*ws, filepath.Join(*ws, "keys", "apicu.pub.pem"), apicu.KeyID(pub))
		return newUser(*admin, console.RoleAdmin)
	case "user-add":
		return newUser(*name, *role)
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
	case "serve":
		tc, err := tlsConfig(*ws, *cert, *key, *addr, *agents)
		if err != nil {
			return fail(err)
		}
		lg := log.New(stderr, "ghost-console: ", log.LstdFlags)
		chans, err := notify.ChannelsFromEnv(os.Getenv, time.Now)
		if err != nil {
			return fail(err)
		}
		ssoc, err := ssoConfig(*ssoMap, *publicURL, *oidcName, *oidcIssuer, *oidcClient, *oidcSecret, *samlMeta, *samlKey, *samlCert)
		if err != nil {
			return fail(err)
		}
		srv := apicu.HardenedServer(*addr, console.New(console.Config{Workspace: w, Secure: true, DaemonSock: *sock, TSA: *tsa, Channels: chans,
			Keys: console.KeysConfig{RPID: *waRPID, Origins: splitComma(*waOrigins), RequireAdminKey: *requireKey}, SSO: ssoc}), lg)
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
	fmt.Fprintln(stderr, "usage: ghost-console init|user-add|break-glass|serve ...")
	return 2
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
	raw, err := os.ReadFile(certPath)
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
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kb}), 0o600); err != nil {
		return err
	}
	return os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644) // #nosec G306 -- certificate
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
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if err := png.Encode(f, img); err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return err
	}
	return f.Close()
}

var _ = http.StatusOK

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
	raw, err := os.ReadFile(mapPath) // #nosec G304 -- operator-given file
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
			b, err := os.ReadFile(secretFile) // #nosec G304 -- secret file from the vault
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
		md, err := os.ReadFile(samlMeta) // #nosec G304 -- operator-given file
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
