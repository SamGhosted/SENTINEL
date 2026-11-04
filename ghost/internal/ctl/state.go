package ctl

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/SamGhosted/SENTINEL/ghost/internal/approval"
	"github.com/SamGhosted/SENTINEL/ghost/internal/mandate"
	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
	"github.com/SamGhosted/SENTINEL/ghost/internal/policy"
)

// mandateFile is the name of one published version. Every version is kept: a
// restart replays them in order, as the registry requires.
func mandateFile(dataDir string, m model.Mandate) string {
	return filepath.Join(dataDir, MandatesDir, m.ID+".v"+strconv.Itoa(m.Version)+".json")
}

// publish records a signed mandate. The attempt is journaled before the book
// is touched and the outcome after it; the signature, window and version order
// are checked by the book (mandate.Registry), not here.
func (s *Server) publish(ctx context.Context, m model.Mandate, who string) (any, error) {
	if !ValidID(m.ID) {
		return nil, errors.New("mandate ID must be letters, digits, '.', '_' or '-' (at most 64)")
	}
	if who == "" {
		who = "operator"
	}
	data := map[string]string{"version": strconv.Itoa(m.Version), "org": m.OrgID, "max_level": m.MaxLevel.String()}
	if err := s.journal(ctx, "mandate.publish_attempt", m.ID, "", who, data); err != nil {
		return nil, fmt.Errorf("not journaled, mandate not published: %w", err)
	}
	if err := s.app.Mandates.Publish(ctx, m, s.clock.Now()); err != nil {
		data["error"] = truncate(err.Error())
		_ = s.journal(ctx, "mandate.publish_refused", m.ID, "", who, data)
		return nil, fmt.Errorf("mandate refused: %w", err)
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
	var persistErr error
	if b, err := EncodeMandate(m); err != nil {
		persistErr = err
	} else {
		persistErr = writeFileAtomic(mandateFile(s.cfg.DataDir, m), b, 0o600)
	}
	if err := s.journal(ctx, "mandate.published", m.ID, "", who, data); err != nil {
		return nil, fmt.Errorf("mandate published but not journaled: %w", err)
	}
	if persistErr != nil {
		return nil, fmt.Errorf("mandate published for this run but not saved (it will not survive a restart): %w", persistErr)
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
	rec := killRecord{Scope: k.Scope, ID: k.ID}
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

// restore replays the persisted mandates, then the kill switches. A mandate
// that no longer validates (expired, key revoked, unknown key) is skipped with
// a notice: it is not usable. A kill switch that cannot be restored stops the
// start: running without a stop the operator engaged would fail open.
func (s *Server) restore(ctx context.Context, warn func(string)) error {
	files, err := filepath.Glob(filepath.Join(s.cfg.DataDir, MandatesDir, "*.json"))
	if err != nil {
		return err
	}
	type item struct {
		m    model.Mandate
		name string
	}
	var items []item
	for _, f := range files {
		b, err := readBounded(f)
		if err != nil {
			return err
		}
		m, err := DecodeMandate(b)
		if err != nil {
			warn(fmt.Sprintf("skipped %s: %v", filepath.Base(f), err))
			continue
		}
		items = append(items, item{m, filepath.Base(f)})
	}
	sort.Slice(items, func(i, j int) bool {
		if items[i].m.ID != items[j].m.ID {
			return items[i].m.ID < items[j].m.ID
		}
		return items[i].m.Version < items[j].m.Version
	})
	for _, it := range items {
		if !ValidID(it.m.ID) || it.name != it.m.ID+".v"+strconv.Itoa(it.m.Version)+".json" {
			warn("skipped " + it.name + ": file name does not match the mandate")
			continue
		}
		if err := s.app.Mandates.Publish(ctx, it.m, s.clock.Now()); err != nil {
			warn(fmt.Sprintf("mandate %s v%d not restored: %v", it.m.ID, it.m.Version, err))
			continue
		}
		s.mu.Lock()
		if len(s.published) == 0 || s.published[len(s.published)-1] != it.m.ID {
			s.published = append(s.published, it.m.ID)
		}
		s.mu.Unlock()
	}
	if len(items) > 0 {
		if err := s.journal(ctx, "mandate.restored", "", "", actor, map[string]string{"files": strconv.Itoa(len(items))}); err != nil {
			return err
		}
	}

	f, err := os.Open(filepath.Join(s.cfg.DataDir, KillFile)) // #nosec G304 -- data directory
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		var r killRecord
		if err := strictDecode(line, &r); err != nil {
			return fmt.Errorf("%s: unreadable line, refusing to start without the recorded stops: %w", KillFile, err)
		}
		switch approval.KillScope(r.Scope) {
		case approval.ScopeMandate:
			if err := s.app.Mandates.Suspend(ctx, r.ID); errors.Is(err, mandate.ErrNotFound) {
				// Not restored above, so not usable: nothing to stop.
				warn(fmt.Sprintf("stop of mandate %q: the mandate is not loaded", r.ID))
			} else if err != nil {
				return fmt.Errorf("restoring the stop of mandate %q: %w", r.ID, err)
			}
		case approval.ScopeOrganisation, approval.ScopeInstance:
			s.app.Stores.SetKillSwitch(r.ID, true)
		default:
			return fmt.Errorf("%s: unknown scope %q", KillFile, r.Scope)
		}
		if err := s.journal(ctx, "killswitch.restored", "", "", actor, map[string]string{"scope": r.Scope, "id": truncate(r.ID)}); err != nil {
			return err
		}
	}
	return sc.Err()
}

func truncate(s string) string {
	const max = 256
	if len(s) <= max {
		return s
	}
	return strings.ToValidUTF8(s[:max], "") + "…"
}
