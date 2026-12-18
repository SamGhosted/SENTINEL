// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package console

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/finding"
	"github.com/SamGhosted/SENTINEL/ghost/internal/trust"
)

// trustScan is one stored inventory run.
type trustScan struct {
	Time  time.Time `json:"time"`
	Certs []struct {
		trust.CertInfo
		Issues []trust.Issue `json:"issues"`
	} `json:"certs"`
}

func (w *Workspace) trustDir() string {
	d := w.path("trust")
	_ = os.MkdirAll(d, 0o700)
	return d
}

// ScanCertificates probes the endpoints, stores the inventory and turns
// the issues into findings (one set, engine "trust").
func (w *Workspace) ScanCertificates(ctx context.Context, endpoints []string, now time.Time) (trustScan, error) {
	if len(endpoints) == 0 || len(endpoints) > 200 {
		return trustScan{}, errors.New("1 à 200 points d'accès (hôte:port)")
	}
	// Public roots, plus the workspace's internal authority for internal
	// endpoints (its certificates are trusted, within its name constraints).
	p := &trust.Prober{}
	if ca, err := trust.OpenCA(w.path("ca")); err == nil {
		if pool, err := x509.SystemCertPool(); err == nil {
			pool.AddCert(ca.Cert)
			p.Roots = pool
		}
	}
	sc := trustScan{Time: now.UTC()}
	for _, e := range endpoints {
		ci := p.Probe(ctx, strings.TrimSpace(e))
		sc.Certs = append(sc.Certs, struct {
			trust.CertInfo
			Issues []trust.Issue `json:"issues"`
		}{ci, trust.Assess(ci, now)})
	}
	b, _ := json.MarshalIndent(sc, "", " ")
	if err := writeAtomic(filepath.Join(w.trustDir(), "scan.json"), b); err != nil {
		return sc, err
	}
	// Each finding points at its certificate in the stored inventory.
	sum := sha256.Sum256(b)
	ref := hex.EncodeToString(sum[:])
	var fs []finding.Finding
	for i, c := range sc.Certs {
		ex, _ := json.Marshal(c.CertInfo)
		for _, is := range c.Issues {
			f, err := finding.New(finding.Draft{Engine: "trust", Technique: "certificate-review", Target: strings.ReplaceAll(c.Endpoint, " ", "_"),
				Rule: is.Rule, Title: is.Title, Key: c.Fingerprint, Severity: finding.Severity(is.Level), Confidence: finding.Confirmed,
				EvidenceOf: finding.Evidence{Ref: finding.Ref(ref, fmt.Sprintf("/certs/%d", i)), SHA256: finding.Digest(string(ex))},
				ObservedAt: now.UTC().Format(time.RFC3339)})
			if err == nil {
				fs = append(fs, f)
			}
		}
	}
	sb, err := setBytes("trust", "certificate-review", endpoints, []string{now.UTC().Format(time.RFC3339)}, fs)
	if err != nil {
		return sc, err
	}
	return sc, writeAtomic(w.path("sets", "trust.json"), sb)
}

type ctRecord struct {
	Domain  string          `json:"domain"`
	Time    time.Time       `json:"time"`
	Total   int             `json:"total"`
	Alerts  []trust.CTAlert `json:"alerts"`
	Known   map[string]bool `json:"known"`
	Issuers []string        `json:"issuers"`
}

// WatchCT checks the domain's Certificate Transparency logs.
func (w *Workspace) WatchCT(ctx context.Context, c *trust.CTClient, domain string, issuers []string, now time.Time) (ctRecord, error) {
	path := filepath.Join(w.trustDir(), "ct-"+fileName(domain)+".json")
	var prev ctRecord
	if b, err := os.ReadFile(path); err == nil { // #nosec G304 -- inside the console's own workspace directory
		_ = json.Unmarshal(b, &prev)
	}
	es, err := c.Search(ctx, domain)
	if err != nil {
		return ctRecord{}, err
	}
	if len(issuers) == 0 {
		issuers = prev.Issuers
	}
	alerts, known := trust.Review(es, trust.CTPolicy{Issuers: issuers}, prev.Known)
	rec := ctRecord{Domain: domain, Time: now.UTC(), Total: len(es), Alerts: alerts, Known: known, Issuers: issuers}
	b, _ := json.MarshalIndent(rec, "", " ")
	return rec, writeAtomic(path, b)
}

// TrustState is what the Confiance view shows.
func (w *Workspace) TrustState() map[string]any {
	out := map[string]any{}
	if b, err := os.ReadFile(filepath.Join(w.trustDir(), "scan.json")); err == nil {
		var sc trustScan
		if json.Unmarshal(b, &sc) == nil {
			out["scan"] = sc
		}
	}
	files, _ := filepath.Glob(filepath.Join(w.trustDir(), "ct-*.json"))
	var cts []ctRecord
	for _, f := range files {
		var r ctRecord
		if b, err := os.ReadFile(f); err == nil && json.Unmarshal(b, &r) == nil { // #nosec G304 -- inside the console's own workspace directory
			r.Known = nil
			cts = append(cts, r)
		}
	}
	out["ct"] = cts
	if ca, err := trust.OpenCA(w.path("ca")); err == nil {
		var issued []trust.Issued
		if b, err := os.ReadFile(w.path("ca", "issued.jsonl")); err == nil {
			for _, l := range strings.Split(strings.TrimSpace(string(b)), "\n") {
				var i trust.Issued
				if json.Unmarshal([]byte(l), &i) == nil {
					issued = append(issued, i)
				}
			}
		}
		sort.Slice(issued, func(i, j int) bool { return issued[i].NotAfter.Before(issued[j].NotAfter) })
		out["ca"] = map[string]any{"subject": ca.Cert.Subject.CommonName, "not_after": ca.Cert.NotAfter, "domains": ca.Cert.PermittedDNSDomains, "issued": issued}
	}
	stamps, _ := filepath.Glob(w.path("reports", "*.tsr"))
	out["timestamps"] = len(stamps)
	return out
}

// stampReport time-stamps a report with the configured authority (best
// effort: a failure is reported, the sealed report stays valid).
func (s *Server) stampReport(ctx context.Context, name string, data []byte) (string, error) {
	if s.cfg.TSA == "" {
		return "", nil
	}
	tok, st, err := (&trust.TSAClient{URL: s.cfg.TSA}).Request(ctx, data)
	if err != nil {
		return "", err
	}
	if err := writeAtomic(s.w.path("reports", name+".tsr"), tok); err != nil {
		return "", err
	}
	return fmt.Sprintf("%s par %s", st.Time.Format(time.RFC3339), st.Authority), nil
}

func (s *Server) trustGet(w http.ResponseWriter, r *http.Request) {
	st := s.w.TrustState()
	st["tsa"] = s.cfg.TSA
	writeJSON(w, http.StatusOK, st)
}

func (s *Server) trustScan(w http.ResponseWriter, r *http.Request) {
	var in struct{ Endpoints []string }
	if err := readJSON(r, 16<<10, &in); err != nil {
		fail(w, http.StatusBadRequest, "requête invalide")
		return
	}
	if !s.busy.TryLock() {
		fail(w, http.StatusTooManyRequests, "une analyse est déjà en cours")
		return
	}
	defer s.busy.Unlock()
	s.act(w, r, "trust.scan", map[string]string{"endpoints": strings.Join(in.Endpoints, ",")}, func() (any, error) {
		return s.w.ScanCertificates(r.Context(), in.Endpoints, s.cfg.Now())
	})
}

func (s *Server) trustCT(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Domain  string
		Issuers []string
	}
	if err := readJSON(r, 4096, &in); err != nil {
		fail(w, http.StatusBadRequest, "requête invalide")
		return
	}
	s.act(w, r, "trust.ct", map[string]string{"domain": in.Domain}, func() (any, error) {
		return s.w.WatchCT(r.Context(), &trust.CTClient{Base: s.cfg.CTBase}, in.Domain, in.Issuers, s.cfg.Now())
	})
}
