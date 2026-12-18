// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package console

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/app"
	"github.com/SamGhosted/SENTINEL/ghost/internal/audit"
	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/conformite"
	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/domaincheck"
	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/nis2"
	"github.com/SamGhosted/SENTINEL/ghost/internal/confaudit"
	"github.com/SamGhosted/SENTINEL/ghost/internal/finding"
	"github.com/SamGhosted/SENTINEL/ghost/internal/inventory"
	"github.com/SamGhosted/SENTINEL/ghost/internal/orgaudit"
	"github.com/SamGhosted/SENTINEL/ghost/internal/pkgvuln"
	"github.com/SamGhosted/SENTINEL/ghost/internal/remediation"
	"github.com/SamGhosted/SENTINEL/ghost/internal/vulnprio"
)

// Workspace is the one directory every module reads and writes:
//
//	users.json           accounts            exports/   collector exports
//	answers.json         organisational review          sets/      findings sets (all modules)
//	nis2.json            NIS2 register       pkgvuln/   authenticated assessment reports
//	pkgdb/               OSV indexes         domain/    domain reports
//	reports/             firm-grade reports  apicu/     hub: policies, events, agents
//	keys/                signing keys        ledger/    the console's signed journal
type Workspace struct {
	Dir      string
	Org      string
	Accounts *Accounts
	mu       sync.Mutex
	led      *audit.FileLedger
	key      ed25519.PrivateKey
	// RemediationPolicy sets the due delays of the actions (E10); zero
	// fields keep the defaults (7, 30, 90 days).
	RemediationPolicy remediation.Policy
	rem               *remediation.Book
	// Country (ISO 3166-1 alpha-2) names the authorities of the NIS2 and
	// GDPR texts (E19); empty: GHOST_COUNTRY, else FR.
	Country string
}

// OpenWorkspace opens (and creates) a workspace.
func OpenWorkspace(dir, org string) (*Workspace, error) {
	for _, d := range []string{"", "exports", "sets", "pkgvuln", "pkgdb", "domain", "reports", "apicu", "keys", "inventory", "bases"} {
		if err := os.MkdirAll(filepath.Join(dir, d), 0o700); err != nil {
			return nil, err
		}
	}
	priv, _, err := app.LoadOrCreateKey(filepath.Join(dir, "keys", "console.key"))
	if err != nil {
		return nil, err
	}
	signer, err := audit.NewEd25519Signer(priv)
	if err != nil {
		return nil, err
	}
	led, err := audit.OpenFileLedger(filepath.Join(dir, "ledger"), audit.Options{Signer: signer})
	if err != nil {
		return nil, err
	}
	if pem, err := audit.MarshalPublicKeyPEM(priv.Public().(ed25519.PublicKey)); err == nil {
		_ = os.WriteFile(filepath.Join(dir, "keys", "console.pub.pem"), pem, 0o644) // #nosec G306 -- public key
	}
	return &Workspace{Dir: dir, Org: org, Accounts: accountsAt(dir), led: led, key: priv}, nil
}

// Close seals the journal.
func (w *Workspace) Close() error {
	_, _ = w.led.Checkpoint(context.Background())
	return w.led.Close()
}

// Journal records an action BEFORE it is applied: if the journal refuses,
// the caller must not act (fail closed).
func (w *Workspace) Journal(actor, kind string, data map[string]string) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.journalEntry(actor, kind, data)
}

// journalEntry appends and signs one entry (the caller serialises).
func (w *Workspace) journalEntry(actor, kind string, data map[string]string) error {
	if _, err := w.led.Append(context.Background(), audit.Event{Time: time.Now().UTC(), Actor: actor, Kind: "console." + kind,
		RequestID: "console-" + time.Now().UTC().Format("20060102T150405.000000000Z"), Data: data}); err != nil {
		return err
	}
	// Sign at once: an action is never left uncovered by a signature.
	_, err := w.led.Checkpoint(context.Background())
	return err
}

func (w *Workspace) path(parts ...string) string {
	return filepath.Join(append([]string{w.Dir}, parts...)...)
}

var safeName = regexp.MustCompile(`[^a-zA-Z0-9._-]+`)

func fileName(s string) string {
	s = safeName.ReplaceAllString(s, "_")
	if len(s) > 80 {
		s = s[:80]
	}
	if s == "" || s[0] == '.' {
		s = "f" + s
	}
	return s
}

func writeAtomic(path string, b []byte) error {
	// A directory removed or moved while the console runs is recreated, so
	// an import never fails on it (lab correction C25).
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil { // #nosec G703 -- inside the console's own workspace directory
		return err
	}
	return os.Rename(tmp, path)
}

func setBytes(engine, technique string, targets, inputs []string, fs []finding.Finding) ([]byte, error) {
	sort.Strings(targets)
	sort.Strings(inputs)
	basis := sha256.Sum256([]byte(engine + "\x00" + strings.Join(inputs, "\x00")))
	set, err := finding.NewSet(finding.Source{Engine: engine, Technique: technique, Targets: targets, Basis: hex.EncodeToString(basis[:])},
		finding.Batch{Findings: fs, Complete: true})
	if err != nil {
		return nil, err
	}
	return set.Marshal()
}

// AddExport stores a collector export and derives everything from it: the
// configuration review, and, when it carries a package inventory and the
// release index is present, the authenticated vulnerability assessment.
func (w *Workspace) AddExport(raw []byte) (string, error) {
	rep, err := confaudit.Audit(raw)
	if err != nil {
		return "", err
	}
	name := hostFile(rep.Platform, rep.Host, rep.Identity)
	w.mu.Lock()
	defer w.mu.Unlock()
	replaced, err := w.keepHistory(name)
	if err != nil {
		return "", err
	}
	if err := writeAtomic(w.path("exports", name+".json"), raw); err != nil {
		return "", err
	}
	fs, err := confaudit.Findings(rep)
	if err != nil {
		return "", err
	}
	b, err := setBytes(confaudit.Engine, confaudit.Technique, []string{rep.Target()}, []string{rep.ExportSHA}, fs)
	if err != nil {
		return "", err
	}
	if err := writeAtomic(w.path("sets", "conf-"+name+".json"), b); err != nil {
		return "", err
	}
	w.feedInventory(raw)
	msg := fmt.Sprintf("configuration %s : %d/100", rep.Target(), rep.Score)
	if replaced != "" {
		msg += fmt.Sprintf(" (remplace le relevé du %s, conservé dans l'historique)", replaced)
	}
	if m, err := w.assessPackages(raw, name); err == nil && m != "" {
		msg += " ; " + m
	}
	return msg, nil
}

// feedInventory folds a collector export into the central inventory (E2/E3).
// It is best-effort: an inventory error never fails an import.
func (w *Workspace) feedInventory(raw []byte) {
	path := w.path("inventory", "inventory.json")
	inv, err := inventory.Load(path)
	if err != nil {
		return
	}
	if inv.FromExport(raw) == "" {
		return
	}
	_ = inv.Save(path)
}

// Inventory returns the central device record.
func (w *Workspace) Inventory() *inventory.Inventory {
	inv, err := inventory.Load(w.path("inventory", "inventory.json"))
	if err != nil {
		return inventory.New()
	}
	return inv
}

// hostFile names a host's files: platform, name and, when the collector
// gave one, a short stable machine key, so two machines of the same name
// never overwrite each other (lab correction C15).
func hostFile(platform, host string, id *confaudit.Identity) string {
	n := platform + "-" + host
	if k := id.Key(); k != "" {
		n += "-" + k
	}
	return fileName(n)
}

// keepHistory moves the previous export of the same machine to the history
// before it is replaced, and returns its collection date ("" if none).
func (w *Workspace) keepHistory(name string) (string, error) {
	cur := w.path("exports", name+".json")
	raw, err := os.ReadFile(cur) // #nosec G304 -- inside the console's own workspace directory
	if err != nil {
		return "", nil
	}
	var e struct {
		CollectedAt string `json:"collected_at"`
	}
	_ = json.Unmarshal(raw, &e)
	if err := os.MkdirAll(w.path("exports", "history"), 0o700); err != nil {
		return "", err
	}
	stamp := fileName(strings.NewReplacer(":", "", "-", "").Replace(e.CollectedAt))
	if err := os.Rename(cur, w.path("exports", "history", name+"-"+stamp+".json")); err != nil {
		return "", err
	}
	if e.CollectedAt == "" {
		return "?", nil
	}
	return e.CollectedAt, nil
}

func (w *Workspace) assessPackages(raw []byte, name string) (string, error) {
	var e struct {
		Host        string              `json:"host"`
		Identity    *confaudit.Identity `json:"identity"`
		CollectedAt string              `json:"collected_at"`
		Data        struct {
			Packages *pkgvuln.Inventory `json:"packages"`
		} `json:"data"`
	}
	if json.Unmarshal(raw, &e) != nil || e.Data.Packages == nil || e.Data.Packages.Check() != nil {
		return "", nil
	}
	inv := *e.Data.Packages
	f, err := os.Open(w.path("pkgdb", "osv-"+strings.NewReplacer(":", "_", " ", "_").Replace(inv.Ecosystem)+".idx.gz"))
	if err != nil {
		return "base de vulnérabilités « " + inv.Ecosystem + " » absente : lancez « Télécharger la base d'une distribution » avec " + inv.Ecosystem, nil
	}
	defer f.Close()
	db, _, err := pkgvuln.ReadIndex(f, inv.Ecosystem, inv.Names())
	if err != nil {
		return "", err
	}
	label := e.Host
	if e.Identity != nil && len(e.Identity.Addresses) > 0 && e.Identity.Addresses[0] != "" {
		label += "@" + e.Identity.Addresses[0]
	}
	kev, epss := w.exploitCatalogues()
	var pro *pkgvuln.Database
	if pe := pkgvuln.ProEcosystem(inv.Ecosystem); pe != "" {
		if pf, err := os.Open(w.path("pkgdb", "osv-"+strings.NewReplacer(":", "_", " ", "_").Replace(pe)+".idx.gz")); err == nil {
			if pdb, _, err := pkgvuln.ReadIndex(pf, pe, inv.Names()); err == nil {
				pro = &pdb
			}
			_ = pf.Close()
		}
	}
	rep, err := pkgvuln.AssessWithPro(label, inv, db, pro, kev, epss)
	if err != nil {
		return "", err
	}
	rb, _ := json.MarshalIndent(rep, "", " ")
	if err := writeAtomic(w.path("pkgvuln", name+".json"), rb); err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	at := e.CollectedAt
	if _, err := time.Parse(time.RFC3339, at); err != nil {
		at = time.Now().UTC().Format(time.RFC3339)
	}
	fs, err := pkgvuln.Findings(rep, hex.EncodeToString(sum[:]), at)
	if err != nil {
		return "", err
	}
	b, err := setBytes("pkgvuln", "authenticated-package-review", []string{"host:" + strings.ReplaceAll(label, " ", "_")}, []string{hex.EncodeToString(sum[:])}, fs)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%d vulnérabilité(s), %d corrigeable(s)", len(rep.Vulns), rep.FixableNow), writeAtomic(w.path("sets", "pkg-"+name+".json"), b)
}

// exploitCatalogues loads the KEV catalogue and the EPSS scores that
// "ghost-pkgvuln update" keeps next to the indexes, when present (lab
// correction C6: they were never read, and the KEV count stayed at 0).
func (w *Workspace) exploitCatalogues() (*vulnprio.KEV, *vulnprio.EPSS) {
	var kev *vulnprio.KEV
	var epss *vulnprio.EPSS
	if raw, err := os.ReadFile(w.path("pkgdb", pkgvuln.KEVFile)); err == nil {
		if k, err := vulnprio.ParseKEV(raw); err == nil {
			kev = &k
		}
	}
	if raw, err := os.ReadFile(w.path("pkgdb", pkgvuln.EPSSFile)); err == nil {
		if e, err := vulnprio.ParseEPSS(raw); err == nil {
			epss = &e
		}
	}
	return kev, epss
}

// SetAnswers stores the organisational review and its findings.
func (w *Workspace) SetAnswers(raw []byte) (string, error) {
	r, err := orgaudit.Evaluate(raw)
	if err != nil {
		return "", err
	}
	fs, err := orgaudit.Findings(r)
	if err != nil {
		return "", err
	}
	b, err := setBytes(orgaudit.Engine, orgaudit.Technique, []string{"org:" + orgaudit.Slug(r.Organisation)}, []string{r.AnswersSHA}, fs)
	if err != nil {
		return "", err
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if err := writeAtomic(w.path("answers.json"), raw); err != nil {
		return "", err
	}
	return fmt.Sprintf("maturité %d/100", r.Score), writeAtomic(w.path("sets", "org.json"), b)
}

// AddSet stores a findings set produced elsewhere (tool import, engines).
func (w *Workspace) AddSet(raw []byte) (string, error) {
	s, err := finding.ParseSet(raw)
	if err != nil {
		return "", err
	}
	name := fileName(s.Source.Engine + "-" + s.Source.Basis[:12])
	w.mu.Lock()
	defer w.mu.Unlock()
	return fmt.Sprintf("%d constat(s) %s", len(s.Findings), s.Source.Engine), writeAtomic(w.path("sets", "ext-"+name+".json"), raw)
}

// Sets returns every findings set of the workspace.
func (w *Workspace) Sets() []finding.Set {
	files, _ := filepath.Glob(w.path("sets", "*.json"))
	sort.Strings(files)
	var out []finding.Set
	for _, f := range files {
		raw, err := os.ReadFile(f) // #nosec G304 -- inside the console's own workspace directory
		if err != nil {
			continue
		}
		if s, err := finding.ParseSet(raw); err == nil {
			out = append(out, s)
		}
	}
	return out
}

// RetireHost moves every stored result of one host (its export, its
// configuration and package findings, its package report) out of the active
// workspace, into retired/<date>/: nothing is erased, the host just stops
// showing (lab correction C29). It returns how many files were moved.
func (w *Workspace) RetireHost(target string, now time.Time) (int, error) {
	files, _ := filepath.Glob(w.path("exports", "*.json"))
	w.mu.Lock()
	defer w.mu.Unlock()
	dest := w.path("retired", now.UTC().Format("20060102T150405Z"))
	moved := 0
	for _, f := range files {
		raw, err := os.ReadFile(f) // #nosec G304 -- inside the console's own workspace directory
		if err != nil {
			continue
		}
		rep, err := confaudit.Audit(raw)
		if err != nil || rep.Target() != target {
			continue
		}
		name := strings.TrimSuffix(filepath.Base(f), ".json")
		for _, rel := range [][]string{{"exports", name + ".json"}, {"sets", "conf-" + name + ".json"},
			{"sets", "pkg-" + name + ".json"}, {"pkgvuln", name + ".json"}} {
			src := w.path(rel...)
			if _, err := os.Stat(src); err != nil {
				continue
			}
			if err := os.MkdirAll(filepath.Join(dest, rel[0]), 0o700); err != nil {
				return moved, err
			}
			if err := os.Rename(src, filepath.Join(dest, rel[0], rel[1])); err != nil {
				return moved, err
			}
			moved++
		}
	}
	if moved == 0 {
		return 0, fmt.Errorf("hôte %q introuvable", target)
	}
	return moved, nil
}

// ConfigReports re-audits the stored exports.
func (w *Workspace) ConfigReports() []confaudit.Report {
	files, _ := filepath.Glob(w.path("exports", "*.json"))
	sort.Strings(files)
	var out []confaudit.Report
	for _, f := range files {
		raw, err := os.ReadFile(f) // #nosec G304 -- inside the console's own workspace directory
		if err != nil {
			continue
		}
		if r, err := confaudit.Audit(raw); err == nil {
			out = append(out, r)
		}
	}
	return out
}

// OrgReport returns the organisational review, if answered.
func (w *Workspace) OrgReport() *orgaudit.Report {
	raw, err := os.ReadFile(w.path("answers.json"))
	if err != nil {
		return nil
	}
	r, err := orgaudit.Evaluate(raw)
	if err != nil {
		return nil
	}
	return &r
}

// VulnReports returns the authenticated assessments.
func (w *Workspace) VulnReports() []pkgvuln.Report {
	files, _ := filepath.Glob(w.path("pkgvuln", "*.json"))
	var out []pkgvuln.Report
	for _, f := range files {
		raw, err := os.ReadFile(f) // #nosec G304 -- inside the console's own workspace directory
		if err != nil {
			continue
		}
		var r pkgvuln.Report
		if json.Unmarshal(raw, &r) == nil {
			out = append(out, r)
		}
	}
	return out
}

// DomainReports returns the stored domain checks.
func (w *Workspace) DomainReports() []domaincheck.Report {
	files, _ := filepath.Glob(w.path("domain", "*.json"))
	var out []domaincheck.Report
	for _, f := range files {
		raw, err := os.ReadFile(f) // #nosec G304 -- inside the console's own workspace directory
		if err != nil {
			continue
		}
		var r domaincheck.Report
		if json.Unmarshal(raw, &r) == nil {
			out = append(out, r)
		}
	}
	return out
}

// SaveDomain stores a domain check.
func (w *Workspace) SaveDomain(r domaincheck.Report) error {
	b, _ := json.MarshalIndent(r, "", " ")
	return writeAtomic(w.path("domain", fileName(r.Domain)+".json"), b)
}

// Register returns the NIS2 register (created on first use).
func (w *Workspace) Register() (nis2.Register, error) {
	raw, err := os.ReadFile(w.path("nis2.json"))
	if errors.Is(err, os.ErrNotExist) {
		a := w.Authorities()
		return nis2.New(w.Org, a.NIS2+" ("+a.CSIRT+")", a.DPA), nil
	}
	if err != nil {
		return nis2.Register{}, err
	}
	return nis2.Parse(raw)
}

// SaveRegister writes the NIS2 register.
func (w *Workspace) SaveRegister(r nis2.Register) error {
	b, _ := json.MarshalIndent(r, "", "  ")
	return writeAtomic(w.path("nis2.json"), b)
}

// Conformity evaluates a framework from everything known.
func (w *Workspace) Conformity(fw string) conformite.Result {
	extra := map[string]bool{}
	for _, d := range w.DomainReports() {
		extra["email"] = d.EmailOK
	}
	return conformite.Evaluate(fw, w.OrgReport(), w.ConfigReports(), extra)
}

// ComplianceFile holds the client's owners and third-party proofs (B33).
const ComplianceFile = "conformite.json"

// ConformityReport is the dated, reproducible report of a framework (B33).
func (w *Workspace) ConformityReport(fw string, at time.Time) (conformite.Dated, error) {
	opt := conformite.Options{At: at, Extra: map[string]bool{}}
	for _, d := range w.DomainReports() {
		opt.Extra["email"] = d.EmailOK
	}
	if b, err := os.ReadFile(w.path(ComplianceFile)); err == nil {
		var c struct {
			Owners     map[string]string             `json:"owners"`
			Imported   map[string][]conformite.Proof `json:"imported"`
			PeriodDays int                           `json:"period_days"`
		}
		if err := json.Unmarshal(b, &c); err != nil {
			return conformite.Dated{}, fmt.Errorf("%s : %w", ComplianceFile, err)
		}
		opt.Owners, opt.Imported, opt.PeriodDays = c.Owners, c.Imported, c.PeriodDays
	} else if !errors.Is(err, os.ErrNotExist) {
		return conformite.Dated{}, err
	}
	return conformite.Report(fw, w.OrgReport(), w.ConfigReports(), opt), nil
}

// tailLines reads the last max lines of a file (bounded read).
func tailLines(path string, max int) []string {
	f, err := os.Open(path) // #nosec G304 -- inside the console's own workspace directory
	if err != nil {
		return nil
	}
	defer f.Close()
	if st, err := f.Stat(); err == nil && st.Size() > 8<<20 {
		_, _ = f.Seek(st.Size()-8<<20, io.SeekStart)
	}
	var lines []string
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64<<10), 64<<10)
	for sc.Scan() {
		lines = append(lines, sc.Text())
		if len(lines) > max {
			lines = lines[1:]
		}
	}
	return lines
}

// importCollected folds every export a collection job wrote into the
// console (configuration review, Parc, package vulnerabilities) and says
// what was imported, machine by machine.
func (w *Workspace) importCollected(dir string) string {
	files, _ := filepath.Glob(filepath.Join(dir, "*.json"))
	if len(files) == 0 {
		return ""
	}
	sort.Strings(files)
	var msgs []string
	for _, f := range files {
		raw, err := os.ReadFile(f) // #nosec G304 -- written by the collection job in its own directory
		if err != nil {
			continue
		}
		host := strings.TrimSuffix(filepath.Base(f), ".json")
		if m, err := w.AddExport(raw); err != nil {
			msgs = append(msgs, host+" : non versé ("+err.Error()+")")
		} else {
			msgs = append(msgs, host+" : "+m)
		}
		_ = os.Remove(f)
	}
	return strings.Join(msgs, " · ")
}

// reassessPackages re-runs the package review of every stored export, after
// a distribution base was downloaded.
func (w *Workspace) reassessPackages() string {
	files, _ := filepath.Glob(w.path("exports", "*.json"))
	sort.Strings(files)
	var msgs []string
	for _, f := range files {
		raw, err := os.ReadFile(f) // #nosec G304 -- inside the console's own workspace directory
		if err != nil {
			continue
		}
		name := strings.TrimSuffix(filepath.Base(f), ".json")
		w.mu.Lock()
		m, err := w.assessPackages(raw, name)
		w.mu.Unlock()
		if err == nil && m != "" {
			msgs = append(msgs, name+" : "+m)
		}
	}
	if len(msgs) == 0 {
		return "aucune machine relevée à réévaluer"
	}
	return strings.Join(msgs, " · ")
}
