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
	// Validity of an agent certificate (default 90 days; renewal: B6).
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
func (w *Workspace) Enroll(cfg AgentsConfig, in EnrollRequest, now time.Time) (EnrollResponse, error) {
	if cfg.BlueURL == "" || cfg.BlueCA == "" {
		return EnrollResponse{}, errors.New("la console n'est pas configurée pour les agents (-agent-blue-url, -agent-blue-ca)")
	}
	blueCA, err := os.ReadFile(cfg.BlueCA)
	if err != nil {
		return EnrollResponse{}, err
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
	validity := cfg.Validity
	if validity <= 0 {
		validity = 90 * 24 * time.Hour
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	// The identity comes from the token, never from the request.
	tpl := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: t.Agent}, DNSNames: []string{t.Agent},
		NotBefore: now.Add(-5 * time.Minute), NotAfter: now.Add(validity), KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tpl, ca, csr.PublicKey, caKey)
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
	if s.cfg.Agents.URL == "" || s.cfg.Agents.BlueURL == "" {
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
