// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

// Package ransomready measures how ready an organisation is to survive
// ransomware (evolution E14): its backups (recent, one isolated or
// immutable copy, encrypted), its restore tests, and a readiness score
// with the priority actions.
//
// The backup solutions are read through drivers, read only: Proxmox
// Backup Server, Veeam Backup & Replication and Synology (their APIs),
// restic and borg (their JSON output, collected by GHOST's collectors or
// given by the administrator), S3 object lock (the AWS CLI's JSON output).
// Every driver is an interface: the tests run without the products.
package ransomready

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// Tri is a three-valued fact: true, false, or not known.
type Tri int8

const (
	Unknown Tri = iota
	No
	Yes
)

func (t Tri) String() string { return [...]string{"inconnu", "non", "oui"}[t] }

// MarshalText writes the French word.
func (t Tri) MarshalText() ([]byte, error) { return []byte(t.String()), nil }

// UnmarshalText reads it back.
func (t *Tri) UnmarshalText(b []byte) error {
	switch string(b) {
	case "oui":
		*t = Yes
	case "non":
		*t = No
	default:
		*t = Unknown
	}
	return nil
}

// Job is one backup set as a solution reports it.
type Job struct {
	Source    string    `json:"source"` // driver: pbs, veeam, synology, restic, borg, s3
	Name      string    `json:"name"`
	LastOK    time.Time `json:"last_success"` // zero: never succeeded
	Encrypted Tri       `json:"encrypted"`
	// Isolated is an offline or immutable copy (object lock, locked
	// retention, hardened repository, removable media kept apart).
	Isolated Tri    `json:"isolated"`
	Detail   string `json:"detail,omitempty"`
}

// Driver reads the backup sets of one solution.
type Driver interface {
	Name() string
	Jobs(ctx context.Context) ([]Job, error)
}

// Check is the verdict on one backup set.
type Check struct {
	Job
	Recent bool     `json:"recent"`
	Gaps   []string `json:"gaps"`
}

// BackupReport sums up the backups.
type BackupReport struct {
	Checks      []Check  `json:"checks"`
	AnyIsolated bool     `json:"any_isolated"` // at least one isolated or immutable copy
	AllRecent   bool     `json:"all_recent"`
	AllEncrypt  bool     `json:"all_encrypted"`
	Errors      []string `json:"errors,omitempty"` // drivers that could not be read
}

// MaxAge is how old the last success may be (default 26 hours: a daily
// backup with some slack).
const MaxAge = 26 * time.Hour

// CheckBackups reads every driver and judges each set at now.
func CheckBackups(ctx context.Context, drivers []Driver, maxAge time.Duration, now time.Time) BackupReport {
	if maxAge <= 0 {
		maxAge = MaxAge
	}
	r := BackupReport{Checks: []Check{}, AllRecent: true, AllEncrypt: true}
	for _, d := range drivers {
		jobs, err := d.Jobs(ctx)
		if err != nil {
			r.Errors = append(r.Errors, d.Name()+" : "+err.Error())
			r.AllRecent = false
			continue
		}
		for _, j := range jobs {
			c := Check{Job: j, Recent: !j.LastOK.IsZero() && now.Sub(j.LastOK) <= maxAge, Gaps: []string{}}
			if !c.Recent {
				if j.LastOK.IsZero() {
					c.Gaps = append(c.Gaps, "aucune sauvegarde réussie")
				} else {
					c.Gaps = append(c.Gaps, fmt.Sprintf("dernière sauvegarde réussie il y a %d h", int(now.Sub(j.LastOK).Hours())))
				}
				r.AllRecent = false
			}
			if j.Encrypted != Yes {
				c.Gaps = append(c.Gaps, "chiffrement "+map[Tri]string{No: "désactivé", Unknown: "non vérifiable"}[j.Encrypted])
				r.AllEncrypt = false
			}
			if j.Isolated == Yes {
				r.AnyIsolated = true
			}
			r.Checks = append(r.Checks, c)
		}
	}
	if len(r.Checks) == 0 {
		r.AllRecent, r.AllEncrypt = false, false
	}
	sort.Slice(r.Checks, func(i, j int) bool {
		if r.Checks[i].Source != r.Checks[j].Source {
			return r.Checks[i].Source < r.Checks[j].Source
		}
		return r.Checks[i].Name < r.Checks[j].Name
	})
	return r
}

// RestoreTest is a restore exercise run by the administrator and followed
// by GHOST (NIS2 art. 21(2)(c)).
type RestoreTest struct {
	ID       string        `json:"id"`
	Planned  time.Time     `json:"planned"`
	Scope    string        `json:"scope"` // what is restored: a server, a mailbox, the whole site
	Done     time.Time     `json:"done,omitempty"`
	Success  *bool         `json:"success,omitempty"`
	Duration time.Duration `json:"duration_ns,omitempty"`
	Notes    string        `json:"notes,omitempty"`
	By       string        `json:"by,omitempty"`
}

// Journal records a change before it is applied.
type Journal func(ctx context.Context, kind string, data map[string]string) error

// Tests keeps the restore tests (JSON file, written atomically).
type Tests struct {
	mu      sync.Mutex
	path    string
	journal Journal
	list    []RestoreTest
}

// OpenTests reads the restore tests.
func OpenTests(path string, j Journal) (*Tests, error) {
	if j == nil {
		return nil, errors.New("ransomready: a journal is required")
	}
	t := &Tests{path: path, journal: j}
	raw, err := os.ReadFile(path) // #nosec G304 -- the workspace's own file
	if err == nil {
		if err := json.Unmarshal(raw, &t.list); err != nil {
			return nil, errors.New("ransomready: damaged restore tests")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	return t, nil
}

func (t *Tests) save() error {
	b, _ := json.Marshal(t.list)
	f, err := os.CreateTemp(filepath.Dir(t.path), ".restore-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer func() { _ = os.Remove(tmp) }()
	if _, err := f.Write(b); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, t.path)
}

// Plan schedules a restore test.
func (t *Tests) Plan(ctx context.Context, when time.Time, scope, who string, now time.Time) (RestoreTest, error) {
	scope = strings.TrimSpace(scope)
	if scope == "" || len(scope) > 300 || when.Before(now.Add(-24*time.Hour)) || when.After(now.AddDate(1, 0, 0)) {
		return RestoreTest{}, errors.New("ransomready: a test needs a scope and a date within the year")
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if len(t.list) >= 1000 {
		return RestoreTest{}, errors.New("ransomready: too many tests kept")
	}
	rt := RestoreTest{ID: fmt.Sprintf("RT-%s-%03d", now.UTC().Format("20060102"), len(t.list)+1), Planned: when.UTC(), Scope: scope, By: who}
	if err := t.journal(ctx, "restore.planned", map[string]string{"test": rt.ID, "by": who, "planned": rt.Planned.Format(time.RFC3339)}); err != nil {
		return RestoreTest{}, err
	}
	t.list = append(t.list, rt)
	return rt, t.save()
}

// Record writes the outcome of a test: the proof of a restore exercise.
func (t *Tests) Record(ctx context.Context, id string, success bool, duration time.Duration, notes, who string, now time.Time) (RestoreTest, error) {
	if duration < 0 || duration > 30*24*time.Hour || len(notes) > 2000 {
		return RestoreTest{}, errors.New("ransomready: invalid duration or notes")
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	for i := range t.list {
		if t.list[i].ID != id {
			continue
		}
		if !t.list[i].Done.IsZero() {
			return RestoreTest{}, errors.New("ransomready: this test is already recorded")
		}
		if err := t.journal(ctx, "restore.recorded", map[string]string{"test": id, "by": who, "success": fmt.Sprint(success), "duration": duration.String()}); err != nil {
			return RestoreTest{}, err
		}
		s := success
		t.list[i].Done, t.list[i].Success, t.list[i].Duration, t.list[i].Notes, t.list[i].By = now.UTC(), &s, duration, strings.TrimSpace(notes), who
		return t.list[i], t.save()
	}
	return RestoreTest{}, errors.New("ransomready: unknown test")
}

// List returns the tests, most recent first.
func (t *Tests) List() []RestoreTest {
	t.mu.Lock()
	defer t.mu.Unlock()
	out := append([]RestoreTest(nil), t.list...)
	sort.Slice(out, func(i, j int) bool { return out[i].Planned.After(out[j].Planned) })
	return out
}

// LastSuccess is the latest successful test (zero: none).
func (t *Tests) LastSuccess() time.Time {
	var last time.Time
	for _, rt := range t.List() {
		if rt.Success != nil && *rt.Success && rt.Done.After(last) {
			last = rt.Done
		}
	}
	return last
}

// Inputs are the facts the score is computed from. Each Tri left Unknown
// counts as not ready (unknown is not safe), and is named in the actions.
type Inputs struct {
	Backups           BackupReport
	LastRestore       time.Time // latest successful restore test
	PrivAccounts      Tri       // dedicated administration accounts
	MFA               Tri       // multi-factor authentication on mail and remote access
	Segmentation      Tri       // network segmentation
	CriticalPatch     Tri       // no exploited (KEV) or critical weakness left unpatched
	RecoveryPlan      Tri       // a disaster recovery plan with objectives
	CriticalUnpatched int       // count, for the action text
}

// Item is one part of the score.
type Item struct {
	Name   string `json:"name"`
	Weight int    `json:"weight"`
	Points int    `json:"points"`
	State  string `json:"state"`
}

// Action is one priority action.
type Action struct {
	Priority int    `json:"priority"` // 1 is first
	Text     string `json:"text"`
}

// Readiness is the score and the actions.
type Readiness struct {
	Score   int      `json:"score"` // 0..100
	Items   []Item   `json:"items"`
	Actions []Action `json:"actions"`
}

// Score computes the readiness at now.
func Score(in Inputs, now time.Time) Readiness {
	var r Readiness
	add := func(name string, weight, points int, state string, action string, prio int) {
		r.Items = append(r.Items, Item{Name: name, Weight: weight, Points: points, State: state})
		r.Score += points
		if points < weight && action != "" {
			r.Actions = append(r.Actions, Action{Priority: prio, Text: action})
		}
	}
	b := in.Backups
	bp := 0
	var bstate []string
	if len(b.Checks) == 0 {
		bstate = append(bstate, "aucune sauvegarde lue")
	} else {
		if b.AllRecent {
			bp += 10
		} else {
			bstate = append(bstate, "pas toutes récentes")
		}
		if b.AnyIsolated {
			bp += 10
		} else {
			bstate = append(bstate, "aucune copie isolée ou immuable")
		}
		if b.AllEncrypt {
			bp += 5
		} else {
			bstate = append(bstate, "chiffrement non vérifié partout")
		}
	}
	add("Sauvegardes", 25, bp, joinOr(bstate, "récentes, une copie isolée, chiffrées"),
		"Avoir une sauvegarde quotidienne réussie de chaque système, dont une copie isolée ou immuable (hors ligne, verrouillage d'objet), chiffrée.", 1)
	rp := 0
	rstate := "aucun test de restauration réussi"
	if !in.LastRestore.IsZero() {
		age := now.Sub(in.LastRestore)
		rstate = fmt.Sprintf("dernier test réussi il y a %d jours", int(age.Hours()/24))
		switch {
		case age <= 183*24*time.Hour:
			rp = 10
		case age <= 365*24*time.Hour:
			rp = 5
		}
	}
	add("Test de restauration", 10, rp, rstate, "Faire un test de restauration au moins tous les six mois et le consigner dans GHOST (preuve NIS2, article 21 c).", 2)
	tri := func(name string, w int, t Tri, ok, action string, prio int) {
		pts := 0
		state := "non évalué (inconnu, donc non acquis)"
		switch t {
		case Yes:
			pts, state = w, ok
		case No:
			state = "absent"
		}
		add(name, w, pts, state, action, prio)
	}
	tri("Double authentification", 15, in.MFA, "imposée", "Imposer la double authentification sur la messagerie, les accès distants et les comptes d'administration.", 1)
	tri("Comptes à privilèges", 10, in.PrivAccounts, "comptes d'administration dédiés", "Séparer les comptes d'administration des comptes de tous les jours, et en limiter le nombre.", 2)
	patch := "Appliquer d'abord les correctifs des faiblesses activement exploitées (catalogue KEV) et critiques."
	if in.CriticalUnpatched > 0 {
		patch = fmt.Sprintf("Appliquer les correctifs des %d faiblesse(s) activement exploitée(s) ou critique(s) encore présentes.", in.CriticalUnpatched)
	}
	tri("Correctifs critiques", 15, in.CriticalPatch, "aucune faiblesse exploitée ou critique en attente", patch, 1)
	tri("Segmentation", 10, in.Segmentation, "réseau cloisonné", "Cloisonner le réseau (postes, serveurs, administration, sauvegardes) pour qu'un poste compromis n'atteigne pas tout.", 3)
	tri("Plan de reprise", 15, in.RecoveryPlan, "plan de reprise avec objectifs", "Rédiger le plan de reprise d'activité (modèle GHOST) avec les durées d'interruption et les pertes de données acceptables.", 2)
	sort.SliceStable(r.Actions, func(i, j int) bool { return r.Actions[i].Priority < r.Actions[j].Priority })
	return r
}

func joinOr(l []string, ok string) string {
	if len(l) == 0 {
		return ok
	}
	return strings.Join(l, ", ")
}
