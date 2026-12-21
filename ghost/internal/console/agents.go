// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package console

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
)

// Enrollment of GHOST agents (A9). The console generates a one-time token
// for a named agent (only its SHA-256 is kept); the agent, installed on the
// machine, sends the token and a certificate request (its private key never
// leaves the machine) to the agents' server of the console, whose
// certificate it pins by fingerprint; the console signs, with a certificate
// authority kept for the agents alone, a client certificate whose identity
// is the agent's name. That certificate is what the GHOST Blue agent
// connector accepts (GHOST_BLUE_AGENT_TLS_CLIENT_CA = this authority).
// Every token and every enrollment is journaled first.

// AgentsConfig is what an enrolled agent needs to reach GHOST Blue.
type AgentsConfig struct {
	// URL is the public address of the console's agents server
	// (https://host:port), shown in the installation command.
	URL string
	// CertSHA256 is the fingerprint of that server's certificate, pinned by
	// the agent at enrollment.
	CertSHA256 string
	// BlueURL is GHOST Blue's agent connector (https://host:port/v1/agent/events)
	// and BlueCA the file of the authority of its certificate.
	BlueURL, BlueCA string
	// Validity of an agent certificate (default 7 days: short, renewed
	// automatically by the agent, B6).
	Validity time.Duration
}

const enrollTokenTTL = 24 * time.Hour

var agentIDRE = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{0,62}$`)

type enrollToken struct {
	Agent   string    `json:"agent"`
	Expires time.Time `json:"expires"`
	Used    bool      `json:"used,omitempty"`
}

var enrollMu sync.Mutex

func (w *Workspace) enrollPath() string { return w.path("agents", "enroll.json") }

func (w *Workspace) enrollTokens() (map[string]enrollToken, error) {
	m := map[string]enrollToken{}
	raw, err := os.ReadFile(w.enrollPath())
	if errors.Is(err, os.ErrNotExist) {
		return m, nil
	}
	if err != nil {
		return nil, err
	}
	return m, json.Unmarshal(raw, &m)
}

func (w *Workspace) saveEnrollTokens(m map[string]enrollToken) error {
	if err := os.MkdirAll(w.path("agents"), 0o700); err != nil {
		return err
	}
	raw, _ := json.MarshalIndent(m, "", " ")
	tmp := w.enrollPath() + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600) // #nosec G304 -- fixed path inside the console workspace
	if err != nil {
		return err
	}
	if _, err := f.Write(raw); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, w.enrollPath())
}

// NewEnrollToken creates the one-time token of agent (valid 24 h).
func (w *Workspace) NewEnrollToken(actor, agent string, now time.Time) (string, error) {
	if !agentIDRE.MatchString(agent) {
		return "", errors.New("nom d'agent : lettres minuscules, chiffres, points et tirets")
	}
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	tok := base64.RawURLEncoding.EncodeToString(b[:])
	sum := sha256.Sum256([]byte(tok))
	if err := w.Journal(actor, "agent.enroll.token", map[string]string{"agent": agent}); err != nil {
		return "", err
	}
	enrollMu.Lock()
	defer enrollMu.Unlock()
	m, err := w.enrollTokens()
	if err != nil {
		return "", err
	}
	for k, t := range m { // forget what can no longer be used
		if t.Used || now.After(t.Expires) {
			delete(m, k)
		}
	}
	m[hex.EncodeToString(sum[:])] = enrollToken{Agent: agent, Expires: now.Add(enrollTokenTTL)}
	return tok, w.saveEnrollTokens(m)
}

// agentsCA loads (or creates) the authority that signs agent certificates.
//
// A new authority is ML-DSA-87 (FIPS 204, post-quantum, P9 A6); an
// existing ECDSA authority keeps working until it is renewed.
func (w *Workspace) agentsCA(now time.Time) (*x509.Certificate, crypto.Signer, error) {
	crtPath, keyPath := w.path("keys", "agents-ca.crt"), w.path("keys", "agents-ca.key")
	if c, err := os.ReadFile(crtPath); err == nil { // #nosec G304 -- fixed path inside the console workspace
		k, err := os.ReadFile(keyPath) // #nosec G304 -- fixed path inside the console workspace
		if err != nil {
			return nil, nil, err
		}
		cb, _ := pem.Decode(c)
		kb, _ := pem.Decode(k)
		if cb == nil || kb == nil {
			return nil, nil, errors.New("autorité des agents illisible")
		}
		cert, err := x509.ParseCertificate(cb.Bytes)
		if err != nil {
			return nil, nil, err
		}
		if kb.Type == "EC PRIVATE KEY" {
			key, err := x509.ParseECPrivateKey(kb.Bytes)
			return cert, key, err
		}
		k8, err := x509.ParsePKCS8PrivateKey(kb.Bytes)
		if err != nil {
			return nil, nil, err
		}
		key, ok := k8.(crypto.Signer)
		if !ok {
			return nil, nil, errors.New("autorité des agents illisible")
		}
		return cert, key, nil
	}
	key, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		return nil, nil, err
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	tpl := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: "GHOST agents CA", Organization: []string{w.Org}},
		NotBefore: now.Add(-time.Hour), NotAfter: now.AddDate(5, 0, 0), IsCA: true, BasicConstraintsValid: true, MaxPathLenZero: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, key.Public(), key)
	if err != nil {
		return nil, nil, err
	}
	kd, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, nil, err
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kd}), 0o600); err != nil {
		return nil, nil, err
	}
	if err := os.WriteFile(crtPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644); err != nil { // #nosec G306 -- public certificate
		return nil, nil, err
	}
	cert, err := x509.ParseCertificate(der)
	return cert, key, err
}

// AgentsCAFile is the authority file to give the GHOST Blue agent connector
// (created if needed).
func (w *Workspace) AgentsCAFile(now time.Time) (string, error) {
	if _, _, err := w.agentsCA(now); err != nil {
		return "", err
	}
	return w.path("keys", "agents-ca.crt"), nil
}

// EnrollRequest is what an agent sends.
type EnrollRequest struct {
	Token string `json:"token"`
	CSR   string `json:"csr"` // PEM
}

// EnrollResponse is what it receives.
type EnrollResponse struct {
	Agent       string `json:"agent"`
	Certificate string `json:"certificate"` // PEM
	AgentsCA    string `json:"agents_ca"`   // PEM
	BlueURL     string `json:"blue_url"`
	BlueCA      string `json:"blue_ca"` // PEM
}

// Enroll checks a one-time token and signs the agent's request.
// issueAgent signs an agent certificate. A revocation refuses every
// certificate of the agent whose NotBefore precedes it, so NotBefore
// (five minutes back, for clock skew) never predates the revocation.
func issueAgent(cfg AgentsConfig, ca *x509.Certificate, caKey crypto.Signer, agent string, pub any, now, floor time.Time) ([]byte, error) {
	validity := cfg.Validity
	if validity <= 0 {
		validity = 7 * 24 * time.Hour
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	if err != nil {
		return nil, err
	}
	tpl := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: agent}, DNSNames: []string{agent},
		NotBefore: notBefore(now, floor), NotAfter: now.Add(validity), KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	return x509.CreateCertificate(rand.Reader, tpl, ca, pub, caKey)
}

func (w *Workspace) Enroll(cfg AgentsConfig, in EnrollRequest, now time.Time) (EnrollResponse, error) {
	// Home mode: the agent reports the computer's state to the console
	// only; GHOST Blue's event connector is optional there.
	var blueCA []byte
	switch {
	case cfg.BlueURL != "" && cfg.BlueCA != "":
		b, err := os.ReadFile(cfg.BlueCA)
		if err != nil {
			return EnrollResponse{}, err
		}
		blueCA = b
	case !w.HomeEnabled():
		return EnrollResponse{}, errors.New("la console n'est pas configurée pour les agents (-agent-blue-url, -agent-blue-ca)")
	}
	sum := sha256.Sum256([]byte(strings.TrimSpace(in.Token)))
	key := hex.EncodeToString(sum[:])
	enrollMu.Lock()
	defer enrollMu.Unlock()
	m, err := w.enrollTokens()
	if err != nil {
		return EnrollResponse{}, err
	}
	t, ok := m[key]
	if !ok || t.Used || now.After(t.Expires) {
		_ = w.Journal("agent", "agent.enroll.refused", map[string]string{"reason": "jeton inconnu, déjà utilisé ou expiré"})
		return EnrollResponse{}, errors.New("jeton inconnu, déjà utilisé ou expiré")
	}
	blk, _ := pem.Decode([]byte(in.CSR))
	if blk == nil || blk.Type != "CERTIFICATE REQUEST" {
		return EnrollResponse{}, errors.New("demande de certificat (PEM) attendue")
	}
	csr, err := x509.ParseCertificateRequest(blk.Bytes)
	if err != nil || csr.CheckSignature() != nil {
		return EnrollResponse{}, errors.New("demande de certificat invalide")
	}
	switch pk := csr.PublicKey.(type) {
	case *ecdsa.PublicKey:
		if pk.Curve != elliptic.P256() && pk.Curve != elliptic.P384() {
			return EnrollResponse{}, errors.New("clé ECDSA P-256 ou P-384 attendue")
		}
	case ed25519.PublicKey, *mldsa.PublicKey:
	default:
		return EnrollResponse{}, errors.New("clé ML-DSA, ECDSA ou Ed25519 attendue")
	}
	// The token is spent before anything is issued (journaled first).
	if err := w.Journal("agent:"+t.Agent, "agent.enroll", map[string]string{"agent": t.Agent}); err != nil {
		return EnrollResponse{}, err
	}
	t.Used = true
	m[key] = t
	if err := w.saveEnrollTokens(m); err != nil {
		return EnrollResponse{}, err
	}
	ca, caKey, err := w.agentsCA(now)
	if err != nil {
		return EnrollResponse{}, err
	}
	// The identity comes from the token, never from the request.
	rev, err := w.AgentRevocations()
	if err != nil {
		return EnrollResponse{}, err
	}
	der, err := issueAgent(cfg, ca, caKey, t.Agent, csr.PublicKey, now, rev[t.Agent])
	if err != nil {
		return EnrollResponse{}, err
	}
	return EnrollResponse{Agent: t.Agent, Certificate: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		AgentsCA: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.Raw})), BlueURL: cfg.BlueURL, BlueCA: string(blueCA)}, nil
}

// EnrollHandler serves POST /v1/agent/enroll on the agents' server.
func (w *Workspace) EnrollHandler(cfg AgentsConfig) http.Handler {
	return http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(rw, "POST attendu", http.StatusMethodNotAllowed)
			return
		}
		var in EnrollRequest
		if err := json.NewDecoder(http.MaxBytesReader(rw, r.Body, 16<<10)).Decode(&in); err != nil {
			http.Error(rw, "requête invalide", http.StatusBadRequest)
			return
		}
		out, err := w.Enroll(cfg, in, time.Now().UTC())
		if err != nil {
			http.Error(rw, err.Error(), http.StatusForbidden)
			return
		}
		rw.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(rw).Encode(out)
	})
}

// InstallCommand is the PowerShell the console shows, to copy on the
// Windows machine (run as administrator, ghost-agent.exe already copied
// into C:\Program Files\GHOST after checking its signature).
func InstallCommand(cfg AgentsConfig, agent, token string) string {
	return fmt.Sprintf(`$g = "$env:ProgramFiles\GHOST\ghost-agent.exe"
& $g enroll -url %s -pin %s -token %s
& $g install
& $g start
& $g status`, cfg.URL, cfg.CertSHA256, token)
}

func (s *Server) agentRoutes() {
	s.mux.HandleFunc("POST /api/agents/enroll", s.need(RoleAdmin, s.agentEnrollToken))
	s.mux.HandleFunc("POST /api/agents/revoke", s.need(RoleAdmin, s.agentRevoke))
}

// agentRevoke revokes an agent's certificates (B6): GHOST Blue refuses it
// at its next connection and it cannot renew.
func (s *Server) agentRevoke(w http.ResponseWriter, r *http.Request) {
	var in struct {
		ID     string `json:"id"`
		Reason string `json:"reason"`
	}
	if err := readJSON(r, 2048, &in); err != nil {
		fail(w, http.StatusBadRequest, "requête invalide")
		return
	}
	if err := s.w.RevokeAgent(sessionOf(r).User, strings.TrimSpace(in.ID), in.Reason, time.Now().UTC()); err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"agent": in.ID, "revoked": "true"})
}

// agentEnrollToken creates an agent's one-time token and the command to
// run on the machine (shown once, never stored in clear).
func (s *Server) agentEnrollToken(w http.ResponseWriter, r *http.Request) {
	var in struct {
		ID string `json:"id"`
	}
	if err := readJSON(r, 1024, &in); err != nil {
		fail(w, http.StatusBadRequest, "requête invalide")
		return
	}
	if s.cfg.Agents.URL == "" || (s.cfg.Agents.BlueURL == "" && !s.w.HomeEnabled()) {
		fail(w, http.StatusServiceUnavailable, "la console n'est pas configurée pour les agents (-agents-addr, -agent-blue-url, -agent-blue-ca)")
		return
	}
	tok, err := s.w.NewEnrollToken(sessionOf(r).User, strings.TrimSpace(in.ID), time.Now().UTC())
	if err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"agent": in.ID, "token": tok, "url": s.cfg.Agents.URL, "pin": s.cfg.Agents.CertSHA256,
		"command": InstallCommand(s.cfg.Agents, in.ID, tok), "expires_hours": "24"})
}

func notBefore(now, floor time.Time) time.Time {
	nb := now.Add(-5 * time.Minute).Truncate(time.Second)
	if !floor.IsZero() && !nb.After(floor) {
		nb = floor.Add(time.Second).Truncate(time.Second)
	}
	return nb
}

// Agent revocation (B6). The list maps an agent to the time of its last
// revocation: every certificate of that agent issued before is refused
// by GHOST Blue (connect.AgentConfig.Revoked reads the same file) and
// cannot be renewed. A new enrollment, with a new one-time token, gives
// the agent a certificate issued after the revocation.

// AgentRevocationsFile is the file to give to ghostd
// (GHOST_BLUE_AGENT_REVOKED).
func (w *Workspace) AgentRevocationsFile() string { return w.path("agents", "revoked.json") }

// AgentRevocations reads the revocation list.
func (w *Workspace) AgentRevocations() (map[string]time.Time, error) {
	m := map[string]time.Time{}
	b, err := os.ReadFile(w.AgentRevocationsFile())
	if errors.Is(err, os.ErrNotExist) {
		return m, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, fmt.Errorf("liste de révocation des agents illisible : %w", err)
	}
	return m, nil
}

// RevokeAgent revokes every current certificate of agent (journaled
// first; fail closed).
func (w *Workspace) RevokeAgent(actor, agent, reason string, now time.Time) error {
	if !agentIDRE.MatchString(agent) {
		return errors.New("identifiant d'agent invalide")
	}
	enrollMu.Lock()
	defer enrollMu.Unlock()
	if err := w.Journal(actor, "agent.revoke", map[string]string{"agent": agent, "reason": reason}); err != nil {
		return err
	}
	m, err := w.AgentRevocations()
	if err != nil {
		return err
	}
	m[agent] = now.UTC().Truncate(time.Second)
	b, _ := json.MarshalIndent(m, "", "  ")
	if err := os.MkdirAll(filepath.Dir(w.AgentRevocationsFile()), 0o700); err != nil {
		return err
	}
	tmp := w.AgentRevocationsFile() + ".tmp"
	if err := os.WriteFile(tmp, append(b, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, w.AgentRevocationsFile())
}

// verifyAgent checks an agent's client certificate (agents' authority,
// unexpired, not revoked) and returns the agent's name.
func (w *Workspace) verifyAgent(peer []*x509.Certificate, now time.Time) (string, error) {
	if len(peer) == 0 {
		return "", errAgentCert
	}
	ca, _, err := w.agentsCA(now)
	if err != nil {
		return "", err
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	cur := peer[0]
	if _, err := cur.Verify(x509.VerifyOptions{Roots: roots, CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		return "", errAgentCert
	}
	agent := cur.Subject.CommonName
	if len(cur.DNSNames) > 0 {
		agent = cur.DNSNames[0]
	}
	rev, err := w.AgentRevocations()
	if err != nil {
		return "", err
	}
	if at, ok := rev[agent]; ok && cur.NotBefore.Before(at) {
		return "", errAgentCert
	}
	return agent, nil
}

// RenewAgent issues a new certificate to an agent that presents its
// current one (verified against the agents' authority, unexpired, not
// revoked) with a request for its new key. The identity comes from the
// presented certificate, never from the request.
func (w *Workspace) RenewAgent(cfg AgentsConfig, peer []*x509.Certificate, csrPEM string, now time.Time) (string, error) {
	if len(peer) == 0 {
		return "", errors.New("certificat d'agent requis (TLS mutuel)")
	}
	ca, caKey, err := w.agentsCA(now)
	if err != nil {
		return "", err
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	cur := peer[0]
	if _, err := cur.Verify(x509.VerifyOptions{Roots: roots, CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		_ = w.Journal("agent", "agent.renew.refused", map[string]string{"reason": "certificat non reconnu ou expiré"})
		return "", errors.New("certificat d'agent non reconnu ou expiré : réenrôler l'agent")
	}
	agent := cur.Subject.CommonName
	if len(cur.DNSNames) > 0 {
		agent = cur.DNSNames[0]
	}
	enrollMu.Lock()
	defer enrollMu.Unlock()
	rev, err := w.AgentRevocations()
	if err != nil {
		return "", err
	}
	if at, ok := rev[agent]; ok && cur.NotBefore.Before(at) {
		_ = w.Journal("agent:"+agent, "agent.renew.refused", map[string]string{"agent": agent, "reason": "révoqué"})
		return "", errors.New("agent révoqué : réenrôler l'agent avec un nouveau jeton")
	}
	blk, _ := pem.Decode([]byte(csrPEM))
	if blk == nil || blk.Type != "CERTIFICATE REQUEST" {
		return "", errors.New("demande de certificat (PEM) attendue")
	}
	csr, err := x509.ParseCertificateRequest(blk.Bytes)
	if err != nil || csr.CheckSignature() != nil {
		return "", errors.New("demande de certificat invalide")
	}
	if _, ok := csr.PublicKey.(*mldsa.PublicKey); !ok {
		if _, ok := csr.PublicKey.(*ecdsa.PublicKey); !ok {
			if _, ok := csr.PublicKey.(ed25519.PublicKey); !ok {
				return "", errors.New("clé ML-DSA, ECDSA ou Ed25519 attendue")
			}
		}
	}
	if err := w.Journal("agent:"+agent, "agent.renew", map[string]string{"agent": agent, "previous_serial": cur.SerialNumber.Text(16)}); err != nil {
		return "", err
	}
	der, err := issueAgent(cfg, ca, caKey, agent, csr.PublicKey, now, rev[agent])
	if err != nil {
		return "", err
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), nil
}

// RenewHandler serves POST /v1/agent/renew on the agents' server (the
// server requests a client certificate; RenewAgent verifies it).
func (w *Workspace) RenewHandler(cfg AgentsConfig) http.Handler {
	return http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.TLS == nil {
			http.Error(rw, "POST en TLS attendu", http.StatusMethodNotAllowed)
			return
		}
		var in struct {
			CSR string `json:"csr"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(rw, r.Body, 16<<10)).Decode(&in); err != nil {
			http.Error(rw, "requête invalide", http.StatusBadRequest)
			return
		}
		crt, err := w.RenewAgent(cfg, r.TLS.PeerCertificates, in.CSR, time.Now().UTC())
		if err != nil {
			http.Error(rw, err.Error(), http.StatusForbidden)
			return
		}
		writeJSON(rw, http.StatusOK, map[string]string{"certificate": crt})
	})
}
