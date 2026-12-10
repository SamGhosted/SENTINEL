package ctl

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/SamGhosted/SENTINEL/ghost/internal/approval"
	"github.com/SamGhosted/SENTINEL/ghost/internal/audit"
	"github.com/SamGhosted/SENTINEL/ghost/internal/mandate"
	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
	"github.com/SamGhosted/SENTINEL/ghost/internal/policy"
)

// mandateFile is the name of one published version. Every version is kept: a
// restart replays them in order, as the registry requires.
func mandateFile(dataDir string, m model.Mandate) string {
	return filepath.Join(dataDir, MandatesDir, m.ID+".v"+strconv.Itoa(m.Version)+".json")
}

// publish records a signed mandate. The attempt is journaled first. The
// version is then saved (a new file, never one that exists) and only then
// handed to the book (mandate.Registry checks signature, window and version
// order); a refused version is removed again. A version is therefore never in
// force unless it will also be restored after a restart: otherwise a narrower
// version published for one run only would give back the broader one.
//
// A mandate with a recorded stop that could not be restored is refused: once
// stopped, it stays stopped (lifting is a separate human decision).
func (s *Server) publish(ctx context.Context, m model.Mandate, who string) (any, error) {
	if !ValidID(m.ID) {
		return nil, errors.New("mandate ID must be letters, digits, '.', '_' or '-' (at most 64)")
	}
	if who == "" {
		who = "operator"
	}
	data := map[string]string{"version": strconv.Itoa(m.Version), "org": truncate(m.OrgID), "max_level": m.MaxLevel.String()}
	if err := s.journal(ctx, "mandate.publish_attempt", m.ID, "", who, data); err != nil {
		return nil, fmt.Errorf("not journaled, mandate not published: %w", err)
	}
	refuse := func(err error) (any, error) {
		data["error"] = truncate(err.Error())
		_ = s.journal(ctx, "mandate.publish_refused", m.ID, "", who, data)
		return nil, fmt.Errorf("mandate refused: %w", err)
	}
	s.mu.Lock()
	stopped := s.stopped[m.ID]
	s.mu.Unlock()
	if stopped {
		return refuse(errors.New("a kill switch is recorded for this mandate; it cannot be published again"))
	}
	if m.Version < 1 {
		return refuse(errors.New("version must be 1 or more"))
	}
	b, err := EncodeMandate(m)
	if err != nil {
		return refuse(err)
	}
	path := mandateFile(s.cfg.DataDir, m)
	if err := writeFileExclusive(path, b, 0o600); err != nil {
		return refuse(fmt.Errorf("not saved, so not published: %w", err))
	}
	if err := s.app.Mandates.Publish(ctx, m, s.clock.Now()); err != nil {
		if rerr := os.Remove(path); rerr != nil {
			err = errors.Join(err, fmt.Errorf("the refused version could not be removed from %s: %w", MandatesDir, rerr))
		}
		return refuse(err)
	}
	s.mu.Lock()
	known := false
	for _, id := range s.published {
		known = known || id == m.ID
	}
	if !known {
		s.published = append(s.published, m.ID)
	}
	s.mu.Unlock()
	if err := s.journal(ctx, "mandate.published", m.ID, "", who, data); err != nil {
		return nil, fmt.Errorf("mandate published but not journaled: %w", err)
	}
	return s.mandateInfo(ctx, m.ID)
}

func (s *Server) mandateInfo(ctx context.Context, id string) (MandateInfo, error) {
	m, err := s.app.Mandates.Mandate(ctx, id)
	if err != nil {
		return MandateInfo{}, err
	}
	return MandateInfo{
		ID: m.ID, OrgID: m.OrgID, Version: m.Version, MaxLevel: m.MaxLevel.String(),
		AssetIDs: append([]string{}, m.AssetIDs...), NotBefore: m.NotBefore, NotAfter: m.NotAfter,
		Suspended: m.Suspended, Active: m.ActiveAt(s.clock.Now()),
	}, nil
}

func (s *Server) listMandates(ctx context.Context) (any, error) {
	s.mu.Lock()
	ids := append([]string(nil), s.published...)
	s.mu.Unlock()
	out := []MandateInfo{}
	for _, id := range ids {
		info, err := s.mandateInfo(ctx, id)
		if err != nil {
			// A mandate whose signatures no longer verify is not shown as usable.
			info = MandateInfo{ID: id, Suspended: true}
		}
		out = append(out, info)
	}
	return out, nil
}

// killRecord is one engaged kill switch, as kept in kill.jsonl.
type killRecord struct {
	Scope string `json:"scope"`
	ID    string `json:"id"`
}

// kill engages a kill switch through the approval service, which checks that
// the subject is entitled to the scope and journals it. Once engaged the stop
// is recorded in kill.jsonl so that a restart restores it.
func (s *Server) kill(ctx context.Context, k KillRequest, who string) (any, error) {
	if who == "" {
		return nil, errors.New("-as is required: who engages the kill switch")
	}
	var err error
	rec := killRecord(k)
	switch approval.KillScope(k.Scope) {
	case approval.ScopeMandate:
		err = s.app.Approvals.EngageMandate(ctx, k.ID, who)
	case approval.ScopeOrganisation:
		err = s.app.Approvals.EngageOrganisation(ctx, k.ID, who)
	case approval.ScopeInstance:
		rec.ID = policy.GlobalKillSwitch
		err = s.app.Approvals.EngageInstance(ctx, who)
	default:
		return nil, fmt.Errorf("scope must be mandate, organisation or instance, not %q", k.Scope)
	}
	// ErrKillNotJournaled: the stop is in force although its entry is
	// missing; keep it across a restart too.
	if err == nil || errors.Is(err, approval.ErrKillNotJournaled) {
		if rec.Scope == string(approval.ScopeMandate) {
			s.mu.Lock()
			s.stopped[rec.ID] = true
			s.mu.Unlock()
		}
		if perr := s.appendKill(rec); perr != nil {
			err = errors.Join(err, fmt.Errorf("stop in force but not saved for a restart: %w", perr))
		}
	}
	if err != nil {
		return nil, err
	}
	return map[string]string{"engaged": k.Scope, "id": rec.ID}, nil
}

func (s *Server) appendKill(r killRecord) error {
	line, err := json.Marshal(r)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(s.cfg.DataDir, 0o700); err != nil {
		return err
	}
	f, err := os.OpenFile(filepath.Join(s.cfg.DataDir, KillFile), os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600) // #nosec G304 -- data directory
	if err != nil {
		return err
	}
	if _, err := f.Write(append(line, '\n')); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

// mandateName is the file name of one saved version: ID.vN.json.
var mandateName = regexp.MustCompile(`^([A-Za-z0-9][A-Za-z0-9._-]{0,63})\.v([1-9][0-9]{0,8})\.json$`)

// restore replays the saved mandates, then the kill switches.
//
// Mandates: every file must be readable and named after the version it
// holds, or the start is refused (a lost version would let an older one
// back). The versions of one mandate are replayed in order; expiry is not a
// reason to skip one (readers check the window themselves), so an expired
// latest version stays the latest. If a version still does not restore
// (signature no longer verifies, key revoked, gap in the versions), the
// mandate is suspended at the last version that did: never an older version
// in force in place of a newer one.
//
// Kill switches: the stops are those of kill.jsonl and every
// killswitch.engaged entry of the verified ledger. A stop found only in the
// ledger (kill.jsonl removed, truncated, or a crash between the entry and the
// file) is restored all the same and written back. A stop on a mandate that
// is not loaded is kept: publishing that mandate is refused. An unreadable
// kill.jsonl stops the start: running without a stop the operator engaged
// would fail open.
func (s *Server) restore(ctx context.Context, warn func(string)) error {
	if err := s.restoreMandates(ctx, warn); err != nil {
		return err
	}
	return s.restoreStops(ctx, warn)
}

func (s *Server) restoreMandates(ctx context.Context, warn func(string)) error {
	dir := filepath.Join(s.cfg.DataDir, MandatesDir)
	if err := checkPrivate(dir, true); errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	files, err := filepath.Glob(filepath.Join(dir, "*.json"))
	if err != nil {
		return err
	}
	byID := map[string][]model.Mandate{}
	for _, f := range files {
		name := filepath.Base(f)
		b, err := readState(f)
		if err != nil {
			return fmt.Errorf("%s/%s: %w", MandatesDir, name, err)
		}
		m, err := DecodeMandate(b)
		if err != nil {
			return fmt.Errorf("%s/%s: unreadable, refusing to start without it: %w", MandatesDir, name, err)
		}
		if !mandateName.MatchString(name) || !ValidID(m.ID) || name != m.ID+".v"+strconv.Itoa(m.Version)+".json" {
			return fmt.Errorf("%s/%s: the file name does not match the mandate it holds; refusing to start", MandatesDir, name)
		}
		byID[m.ID] = append(byID[m.ID], m)
	}
	ids := make([]string, 0, len(byID))
	for id := range byID {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	restored := 0
	for _, id := range ids {
		vs := byID[id]
		sort.Slice(vs, func(i, j int) bool { return vs[i].Version < vs[j].Version })
		loaded := 0
		for _, m := range vs {
			// The window start as "now": expiry is checked by every reader,
			// not here. The signatures are verified as at publication.
			if err := s.app.Mandates.Publish(ctx, m, m.NotBefore); err != nil {
				warn(fmt.Sprintf("mandate %s v%d not restored: %v", id, m.Version, err))
				break
			}
			loaded = m.Version
			restored++
		}
		latest := vs[len(vs)-1].Version
		if loaded == 0 {
			continue
		}
		s.mu.Lock()
		s.published = append(s.published, id)
		s.mu.Unlock()
		if loaded < latest {
			if err := s.app.Mandates.Suspend(ctx, id); err != nil {
				return fmt.Errorf("suspending mandate %q: %w", id, err)
			}
			warn(fmt.Sprintf("mandate %s suspended: v%d is saved but only v%d could be restored", id, latest, loaded))
			if err := s.journal(ctx, "mandate.restore_incomplete", id, "", actor, map[string]string{
				"restored_version": strconv.Itoa(loaded), "latest_version": strconv.Itoa(latest),
			}); err != nil {
				return err
			}
		}
	}
	if restored > 0 {
		return s.journal(ctx, "mandate.restored", "", "", actor, map[string]string{"versions": strconv.Itoa(restored)})
	}
	return nil
}

// readKillFile returns the stops recorded in kill.jsonl.
func (s *Server) readKillFile() ([]killRecord, error) {
	path := filepath.Join(s.cfg.DataDir, KillFile)
	b, err := readState(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("%s: %w", KillFile, err)
	}
	return parseKill(b)
}

// parseKill reads the JSON lines of kill.jsonl; any unreadable line is an
// error.
func parseKill(b []byte) ([]killRecord, error) {
	var out []killRecord
	for _, line := range bytes.Split(b, []byte("\n")) {
		line = bytes.TrimSpace(line)
		if len(line) == 0 {
			continue
		}
		var r killRecord
		if err := strictDecode(line, &r); err != nil {
			return nil, fmt.Errorf("%s: unreadable line, refusing to start without the recorded stops: %w", KillFile, err)
		}
		out = append(out, r)
	}
	return out, nil
}

// ledgerStops returns the stops journaled in the ledger (killswitch.engaged),
// read from the verified ledger.
func (s *Server) ledgerStops() ([]killRecord, error) {
	pemData, err := readBounded(s.app.PubPath)
	if err != nil {
		return nil, err
	}
	pubs, err := audit.ParseLedgerKeysPEM(pemData)
	if err != nil {
		return nil, err
	}
	var out []killRecord
	_, err = audit.ReadVerified(s.app.Dir, pubs, nil, func(e audit.Entry) error {
		if e.Event.Kind == approval.KindKill {
			out = append(out, killRecord{Scope: e.Event.Data["scope"], ID: e.Event.Data["id"]})
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("reading the stops from the ledger: %w", err)
	}
	return out, nil
}

func (s *Server) restoreStops(ctx context.Context, warn func(string)) error {
	fromFile, err := s.readKillFile()
	if err != nil {
		return err
	}
	fromLedger, err := s.ledgerStops()
	if err != nil {
		return err
	}
	seen := map[killRecord]bool{}
	var stops []killRecord
	for _, r := range fromFile {
		if !seen[r] {
			seen[r] = true
			stops = append(stops, r)
		}
	}
	for _, r := range fromLedger {
		if seen[r] {
			continue
		}
		seen[r] = true
		stops = append(stops, r)
		warn(fmt.Sprintf("stop %s %q is in the ledger but not in %s: restored and written back", r.Scope, r.ID, KillFile))
		if err := s.appendKill(r); err != nil {
			return fmt.Errorf("writing back the stop %s %q: %w", r.Scope, r.ID, err)
		}
	}
	for _, r := range stops {
		switch approval.KillScope(r.Scope) {
		case approval.ScopeMandate:
			s.mu.Lock()
			s.stopped[r.ID] = true
			s.mu.Unlock()
			if err := s.app.Mandates.Suspend(ctx, r.ID); errors.Is(err, mandate.ErrNotFound) {
				warn(fmt.Sprintf("stop of mandate %q: the mandate is not loaded; publishing it will be refused", r.ID))
			} else if err != nil {
				return fmt.Errorf("restoring the stop of mandate %q: %w", r.ID, err)
			}
		case approval.ScopeOrganisation, approval.ScopeInstance:
			if r.ID == "" {
				return fmt.Errorf("%s: a stop of scope %s without id", KillFile, r.Scope)
			}
			s.app.Stores.SetKillSwitch(r.ID, true)
		default:
			return fmt.Errorf("%s: unknown scope %q", KillFile, r.Scope)
		}
		if err := s.journal(ctx, "killswitch.restored", "", "", actor, map[string]string{"scope": r.Scope, "id": truncate(r.ID)}); err != nil {
			return err
		}
	}
	return nil
}

func truncate(s string) string {
	const max = 256
	if len(s) <= max {
		return s
	}
	return strings.ToValidUTF8(s[:max], "") + "…"
}
