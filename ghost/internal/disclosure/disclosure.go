// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

// Package disclosure keeps the register of coordinated disclosures
// (docs/ghost/ARCHITECTURE.md §12.3): a weakness found during an authorized
// assessment in third-party software is reported to the vendor only after the
// client was informed and agreed, and every step is an event of the audit
// ledger.
//
// The package only records and frames the steps. It sends nothing: the report
// itself is made by a person through the vendor's security channel or the
// national CERT, and then recorded here.
package disclosure

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/SamGhosted/SENTINEL/ghost/internal/audit"
	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
	"github.com/SamGhosted/SENTINEL/ghost/internal/policy"
)

var (
	ErrInvalid   = errors.New("disclosure: invalid identifier, actor or vendor")
	ErrExists    = errors.New("disclosure: already opened")
	ErrNotFound  = errors.New("disclosure: not found")
	ErrOrder     = errors.New("disclosure: step not allowed at this stage")
	ErrNotClient = errors.New("disclosure: only a client-side approver of the mandate can answer for the client")
	ErrNoJournal = errors.New("disclosure: step could not be journaled")
)

const maxFieldBytes = 256

const actor = "ghost.disclosure"

// Config injects the dependencies. All fields are required.
type Config struct {
	Ledger audit.Ledger
	// Approvers tells who speaks for the client: the client's answer
	// (agreement or refusal) comes from a client-side approver of the mandate.
	Approvers policy.ApproverDirectory
	Clock     policy.Clock
	// Delay between the report and the end of the coordinated period; zero
	// means model.DefaultDisclosureDelay (90 days).
	Delay time.Duration
}

// Tracker is the in-memory view of the disclosures, rebuilt from the ledger
// by the component that owns persistence. Each step is journaled first; if
// the ledger refuses, the state does not change (fail closed).
type Tracker struct {
	cfg   Config
	mu    sync.Mutex
	items map[string]model.Disclosure
}

func New(cfg Config) (*Tracker, error) {
	if cfg.Ledger == nil || cfg.Approvers == nil || cfg.Clock == nil || cfg.Delay < 0 {
		return nil, errors.New("disclosure: ledger, approver directory and clock are required")
	}
	if cfg.Delay == 0 {
		cfg.Delay = model.DefaultDisclosureDelay
	}
	return &Tracker{cfg: cfg, items: map[string]model.Disclosure{}}, nil
}

func validField(s string) bool {
	return strings.TrimSpace(s) != "" && len(s) <= maxFieldBytes && utf8.ValidString(s) && !strings.ContainsAny(s, "\x00\n\r")
}

// Open registers a weakness found in third-party software of a mandate's
// assessment. The client is informed first (§12.3): the first stage is
// "client_informed", recorded by the operator who informed them.
func (t *Tracker) Open(ctx context.Context, mandateID, id, findingID, vendor, operator string) (model.Disclosure, error) {
	if !validField(mandateID) || !validField(id) || !validField(findingID) || !validField(vendor) || !validField(operator) {
		return model.Disclosure{}, ErrInvalid
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if _, ok := t.items[id]; ok {
		return model.Disclosure{}, ErrExists
	}
	d := model.Disclosure{ID: id, MandateID: mandateID, FindingID: findingID, Vendor: vendor, Stage: model.DisclosureClientInformed}
	if err := t.journal(ctx, d, operator); err != nil {
		return model.Disclosure{}, err
	}
	t.items[id] = d
	return d, nil
}

// ClientAnswer records the client's agreement (agree) or refusal. The answer
// must come from a client-side approver of the mandate; a refusal is final.
func (t *Tracker) ClientAnswer(ctx context.Context, id, clientSubject string, agree bool) (model.Disclosure, error) {
	next := model.DisclosureClientConsent
	if !agree {
		next = model.DisclosureClientDeclined
	}
	return t.step(ctx, id, clientSubject, next, true)
}

// Report records that the weakness was reported to the vendor (or CERT). It
// needs the client's agreement and starts the coordinated period.
func (t *Tracker) Report(ctx context.Context, id, operator string) (model.Disclosure, error) {
	return t.step(ctx, id, operator, model.DisclosureReported, false)
}

// Acknowledge records the vendor's acknowledgement of receipt.
func (t *Tracker) Acknowledge(ctx context.Context, id, operator string) (model.Disclosure, error) {
	return t.step(ctx, id, operator, model.DisclosureAcknowledged, false)
}

// FixPublished records that the vendor published a fix; it closes the case.
func (t *Tracker) FixPublished(ctx context.Context, id, operator string) (model.Disclosure, error) {
	return t.step(ctx, id, operator, model.DisclosureFixPublished, false)
}

// allowed lists, for each stage, the stages that may follow it.
var allowed = map[model.DisclosureStage][]model.DisclosureStage{
	model.DisclosureClientInformed: {model.DisclosureClientConsent, model.DisclosureClientDeclined},
	model.DisclosureClientConsent:  {model.DisclosureReported},
	model.DisclosureReported:       {model.DisclosureAcknowledged, model.DisclosureFixPublished},
	model.DisclosureAcknowledged:   {model.DisclosureFixPublished},
}

func (t *Tracker) step(ctx context.Context, id, who string, next model.DisclosureStage, byClient bool) (model.Disclosure, error) {
	if !validField(id) || !validField(who) {
		return model.Disclosure{}, ErrInvalid
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	d, ok := t.items[id]
	if !ok {
		return model.Disclosure{}, ErrNotFound
	}
	permitted := false
	for _, s := range allowed[d.Stage] {
		permitted = permitted || s == next
	}
	if !permitted {
		return model.Disclosure{}, fmt.Errorf("%w: %s after %s", ErrOrder, next, d.Stage)
	}
	if byClient {
		role, err := t.cfg.Approvers.Role(ctx, d.MandateID, who)
		if err != nil {
			return model.Disclosure{}, fmt.Errorf("disclosure: approver directory: %w", err)
		}
		if role != policy.ClientApprover {
			return model.Disclosure{}, ErrNotClient
		}
	}
	d.Stage = next
	if next == model.DisclosureReported {
		d.ReportedAt = t.cfg.Clock.Now().UTC()
		d.Deadline = d.ReportedAt.Add(t.cfg.Delay)
	}
	if err := t.journal(ctx, d, who); err != nil {
		return model.Disclosure{}, err
	}
	t.items[id] = d
	return d, nil
}

func (t *Tracker) journal(ctx context.Context, d model.Disclosure, who string) error {
	data := map[string]string{
		"disclosure_id": d.ID, "finding_id": d.FindingID, "vendor": d.Vendor, "stage": string(d.Stage), "by": who,
	}
	if !d.Deadline.IsZero() {
		data["reported_at"] = d.ReportedAt.Format(time.RFC3339)
		data["deadline"] = d.Deadline.Format(time.RFC3339)
	}
	_, err := t.cfg.Ledger.Append(ctx, audit.Event{
		Time: t.cfg.Clock.Now(), Actor: actor, Kind: "disclosure." + string(d.Stage), MandateID: d.MandateID, Data: data,
	})
	if err != nil {
		return fmt.Errorf("%w: %v", ErrNoJournal, err)
	}
	return nil
}

// Get returns one disclosure.
func (t *Tracker) Get(id string) (model.Disclosure, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	d, ok := t.items[id]
	return d, ok
}

// Overdue lists, oldest deadline first, the disclosures reported to the
// vendor whose coordinated period ended without a published fix. Publishing
// the weakness is a decision for the people involved; GHOST only points it
// out.
func (t *Tracker) Overdue() []model.Disclosure {
	now := t.cfg.Clock.Now()
	t.mu.Lock()
	defer t.mu.Unlock()
	var out []model.Disclosure
	for _, d := range t.items {
		if (d.Stage == model.DisclosureReported || d.Stage == model.DisclosureAcknowledged) && !now.Before(d.Deadline) {
			out = append(out, d)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Deadline.Before(out[j].Deadline) })
	return out
}
