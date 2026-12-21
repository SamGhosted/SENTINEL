// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package main

import (
	"bytes"
	"crypto/mldsa"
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
	"fmt"
	"github.com/SamGhosted/SENTINEL/ghost/internal/pqtls"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// enroll registers the agent with the console (A9): its key is generated
// here and never leaves the machine; the console's agents server is
// authenticated by the fingerprint of its certificate, shown by the console
// with the one-time token; the console signs the agent's certificate, the
// identity coming from the token. The files land next to the configuration.
func enroll(url, pin, token, cfgPath string, stdout io.Writer) error {
	pin = strings.ToLower(strings.TrimSpace(pin))
	if url == "" || token == "" || len(pin) != 64 {
		return errors.New("-url, -token et -pin (empreinte SHA-256 donnée par la console) sont requis")
	}
	want, err := hex.DecodeString(pin)
	if err != nil {
		return errors.New("-pin : empreinte hexadécimale attendue")
	}
	if _, err := os.Stat(cfgPath); err == nil { // #nosec G703 -- path chosen by the local administrator
		return fmt.Errorf("%s existe déjà : l'agent est déjà enrôlé (le supprimer pour recommencer)", cfgPath)
	}
	dir := filepath.Dir(cfgPath)
	if err := secureDir(dir); err != nil {
		return fmt.Errorf("dossier %s : %w", dir, err)
	}
	// The agent's key is ML-DSA-65 (FIPS 204, post-quantum, P9 A6).
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		return err
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "ghost-agent"}}, key)
	if err != nil {
		return err
	}
	body, _ := json.Marshal(map[string]string{"token": strings.TrimSpace(token),
		"csr": string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER}))})
	client, err := pinnedClient(want, nil)
	if err != nil {
		return err
	}
	resp, err := client.Post(strings.TrimRight(url, "/")+"/v1/agent/enroll", "application/json", bytes.NewReader(body)) // #nosec G704 -- console URL given by the administrator, server pinned by fingerprint
	if err != nil {
		return fmt.Errorf("enrôlement : %w", err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("enrôlement refusé (%d) : %s", resp.StatusCode, bytes.TrimSpace(raw))
	}
	var out struct {
		Agent, Certificate, AgentsCA, BlueURL, BlueCA string
	}
	var wire map[string]string
	if err := json.Unmarshal(raw, &wire); err != nil {
		return errors.New("réponse illisible")
	}
	out.Agent, out.Certificate, out.AgentsCA, out.BlueURL, out.BlueCA = wire["agent"], wire["certificate"], wire["agents_ca"], wire["blue_url"], wire["blue_ca"]
	if blk, _ := pem.Decode([]byte(out.Certificate)); blk == nil || out.Agent == "" || (out.BlueURL == "") != (out.BlueCA == "") {
		return errors.New("réponse incomplète de la console")
	}
	kd, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return err
	}
	files := map[string][]byte{
		"agent.key":     pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kd}),
		"agent.crt":     []byte(out.Certificate),
		"ghost-ca.crt":  []byte(out.BlueCA),
		"agents-ca.crt": []byte(out.AgentsCA),
	}
	for name, b := range files {
		if err := os.WriteFile(filepath.Join(dir, name), b, 0o600); err != nil { // #nosec G703 -- fixed names in the administrator's directory
			return err
		}
	}
	cfg := map[string]any{"id": out.Agent, "state_dir": dir, "blue_url": out.BlueURL, "blue_ca": filepath.Join(dir, "ghost-ca.crt"),
		"console_url": strings.TrimRight(url, "/"), "console_pin": pin,
		"agent_cert": filepath.Join(dir, "agent.crt"), "agent_key": filepath.Join(dir, "agent.key")}
	cb, _ := json.MarshalIndent(cfg, "", "  ")
	if err := os.WriteFile(cfgPath, cb, 0o600); err != nil { // #nosec G703 -- path chosen by the local administrator
		return err
	}
	if out.BlueURL == "" {
		fmt.Fprintf(stdout, "agent %s enrôlé (mode Maison) ; configuration %s ; état du poste envoyé à la console %s\n", out.Agent, cfgPath, url)
		return nil
	}
	fmt.Fprintf(stdout, "agent %s enrôlé ; configuration %s ; envoi vers %s\n", out.Agent, cfgPath, out.BlueURL)
	return nil
}

// pinnedClient talks to the console's agents server, authenticated by the
// SHA-256 of its certificate (self-signed or private: the system roots are
// not used); cert, when set, is the agent's client certificate (renewal).
func pinnedClient(want []byte, cert *tls.Certificate) (*http.Client, error) {
	tc := pqtls.Strict(&tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: true, // #nosec G402 -- replaced by the pin below
		// VerifyConnection (not VerifyPeerCertificate) also runs on resumed
		// sessions, so the pin cannot be bypassed by session resumption.
		VerifyConnection: func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 {
				return errors.New("aucun certificat présenté")
			}
			sum := sha256.Sum256(cs.PeerCertificates[0].Raw)
			if subtle.ConstantTimeCompare(sum[:], want) != 1 {
				return fmt.Errorf("empreinte du serveur %x différente de celle donnée par la console", sum)
			}
			return nil
		}})
	if cert != nil {
		tc.Certificates = []tls.Certificate{*cert}
	}
	return &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{TLSClientConfig: tc, Proxy: nil}}, nil
}

// renewDue reports whether the certificate has less than a third of its
// lifetime left.
func renewDue(c *x509.Certificate, now time.Time) bool {
	life := c.NotAfter.Sub(c.NotBefore)
	return c.NotAfter.Sub(now) < life/3
}

// renew replaces the agent's key and certificate (B6): a new ML-DSA-65
// key, a request signed with it, sent with the current certificate. The
// key is written before the certificate (the transport reads them again
// when the certificate file changes).
func renew(consoleURL, pin, certFile, keyFile string, force bool, now time.Time) (bool, error) {
	want, err := hex.DecodeString(strings.ToLower(strings.TrimSpace(pin)))
	if consoleURL == "" || err != nil || len(want) != sha256.Size {
		return false, errors.New("console_url et console_pin manquent dans la configuration : réenrôler l'agent")
	}
	cur, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return false, err
	}
	leaf, err := x509.ParseCertificate(cur.Certificate[0])
	if err != nil {
		return false, err
	}
	if !force && !renewDue(leaf, now) {
		return false, nil
	}
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		return false, err
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "ghost-agent"}}, key)
	if err != nil {
		return false, err
	}
	client, err := pinnedClient(want, &cur)
	if err != nil {
		return false, err
	}
	body, _ := json.Marshal(map[string]string{"csr": string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER}))})
	resp, err := client.Post(strings.TrimRight(consoleURL, "/")+"/v1/agent/renew", "application/json", bytes.NewReader(body)) // #nosec G704 -- console URL from the enrollment, server pinned
	if err != nil {
		return false, fmt.Errorf("renouvellement : %w", err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK {
		return false, fmt.Errorf("renouvellement refusé (%d) : %s", resp.StatusCode, bytes.TrimSpace(raw))
	}
	var out struct {
		Certificate string `json:"certificate"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return false, errors.New("réponse illisible")
	}
	blk, _ := pem.Decode([]byte(out.Certificate))
	if blk == nil {
		return false, errors.New("certificat absent de la réponse")
	}
	nc, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		return false, err
	}
	if pk, ok := nc.PublicKey.(*mldsa.PublicKey); !ok || !pk.Equal(key.Public()) {
		return false, errors.New("le certificat reçu ne correspond pas à la nouvelle clé")
	}
	kd, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return false, err
	}
	if err := replaceFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kd})); err != nil {
		return false, err
	}
	return true, replaceFile(certFile, []byte(out.Certificate))
}

func replaceFile(p string, b []byte) error {
	tmp := p + ".new"
	if err := os.WriteFile(tmp, b, 0o600); err != nil { // #nosec G703 -- the agent's own files
		return err
	}
	return os.Rename(tmp, p) // #nosec G703 -- the agent's own files
}
