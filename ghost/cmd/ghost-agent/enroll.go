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
	// The console's certificate is self-signed or private: it is pinned by
	// its fingerprint instead of being checked against the system roots.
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
	client := &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{TLSClientConfig: tc, Proxy: nil}}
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
	if blk, _ := pem.Decode([]byte(out.Certificate)); blk == nil || out.Agent == "" || out.BlueURL == "" || out.BlueCA == "" {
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
		"agent_cert": filepath.Join(dir, "agent.crt"), "agent_key": filepath.Join(dir, "agent.key")}
	cb, _ := json.MarshalIndent(cfg, "", "  ")
	if err := os.WriteFile(cfgPath, cb, 0o600); err != nil { // #nosec G703 -- path chosen by the local administrator
		return err
	}
	fmt.Fprintf(stdout, "agent %s enrôlé ; configuration %s ; envoi vers %s\n", out.Agent, cfgPath, out.BlueURL)
	return nil
}
