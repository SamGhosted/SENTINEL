// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package cases

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/detect"
	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/monitor"
	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/respond"
)

// Item is one line of a case's timeline.
type Item struct {
	At       time.Time `json:"at"`
	Kind     string    `json:"kind"` // event, alert, response, case
	Ref      string    `json:"ref"`  // event seq, alert ID, response ID, history position
	Summary  string    `json:"summary"`
	Host     string    `json:"host,omitempty"`
	User     string    `json:"user,omitempty"`
	SrcIP    string    `json:"src_ip,omitempty"`
	Artifact string    `json:"artifact,omitempty"` // for an event: the artifact holding it
}

// Timeline is the chronology of a case.
type Timeline struct {
	Case      string `json:"case"`
	Items     []Item `json:"items"`
	Truncated bool   `json:"truncated"` // more events than MaxTimelineEvents
}

// MaxTimelineEvents bounds the events of a timeline (the first ones in time
// are kept; the case history, alerts and responses always are).
const MaxTimelineEvents = 5000

// Sources lets the timeline name the alerts and responses of a case that
// are still known to the instance (both optional).
type Sources struct {
	Alert     func(id string) (detect.Alert, bool)
	Responses func(alert string) []respond.Response
}

// Timeline assembles the chronology of a case: the events of its
// artifacts (each once, by event number), its alerts and responses, and
// its own history. Every artifact is verified as it is read: a modified
// artifact fails the timeline.
func (b *Book) Timeline(id string, src Sources) (Timeline, error) {
	c, ok := b.Get(id)
	if !ok {
		return Timeline{}, ErrUnknownCase
	}
	t := Timeline{Case: id, Items: []Item{}}
	seen := map[uint64]bool{}
	var events []Item
	for _, a := range c.Artifacts {
		if a.Source == "host" {
			continue // a host element is not a list of events (its entry is in the history)
		}
		evs, err := b.Content(id, a.ID)
		if err != nil {
			return Timeline{}, err
		}
		for _, e := range evs {
			if seen[e.Seq] {
				continue
			}
			seen[e.Seq] = true
			events = append(events, eventItem(e, a.ID))
		}
	}
	sortItems(events)
	if len(events) > MaxTimelineEvents {
		events, t.Truncated = events[:MaxTimelineEvents], true
	}
	t.Items = append(t.Items, events...)
	for _, aid := range c.Alerts {
		if src.Alert != nil {
			if a, ok := src.Alert(aid); ok {
				t.Items = append(t.Items, Item{At: a.LastSeen, Kind: "alert", Ref: a.ID,
					Summary: fmt.Sprintf("%s (%s, %s): %s", a.Rule, a.Severity, a.Entity.Kind, a.Title)})
			} else {
				t.Items = append(t.Items, Item{At: c.Opened, Kind: "alert", Ref: aid, Summary: "alert no longer kept in memory (see the ledger)"})
			}
		}
		if src.Responses != nil {
			for _, r := range src.Responses(aid) {
				t.Items = append(t.Items, Item{At: r.Updated, Kind: "response", Ref: r.ID,
					Summary: fmt.Sprintf("%s: %s", r.Action, r.Status)})
			}
		}
	}
	for _, e := range c.History {
		t.Items = append(t.Items, Item{At: e.At, Kind: "case", Ref: strconv.Itoa(e.N), Summary: historyLine(e)})
	}
	sortItems(t.Items)
	return t, nil
}

func eventItem(e monitor.Event, artifact string) Item {
	it := Item{At: e.Received, Kind: "event", Ref: strconv.FormatUint(e.Seq, 10), Host: e.Host, User: e.User, Artifact: artifact,
		Summary: fmt.Sprintf("%s %s %s", e.Kind, e.Action, e.Outcome)}
	if e.SrcIP.IsValid() {
		it.SrcIP = e.SrcIP.String()
	}
	if e.Process != "" {
		it.Summary += " " + e.Process
	}
	return it
}

func historyLine(e Entry) string {
	switch e.Kind {
	case KindOpened:
		return fmt.Sprintf("case opened by %s: %s", e.By, e.Data["title"])
	case KindLinked:
		return fmt.Sprintf("alert %s linked by %s", e.Data["alert"], e.By)
	case KindNote:
		return fmt.Sprintf("note by %s", e.By)
	case KindStatus:
		return fmt.Sprintf("status %s -> %s by %s: %s", e.Data["from"], e.Data["status"], e.By, e.Data["reason"])
	case KindCollected:
		return fmt.Sprintf("artifact %s (%s, %s events) collected by %s", e.Data["artifact"], e.Data["source"], e.Data["events"], e.By)
	case KindVerified:
		return fmt.Sprintf("artifacts verified by %s: %s ok, %s failed", e.By, e.Data["ok"], e.Data["failed"])
	case KindExported:
		return fmt.Sprintf("case exported by %s (bundle %s)", e.By, e.Data["bundle_digest"])
	case KindEvidence:
		return fmt.Sprintf("evidence %s (%s from %s, tool %s, sha256 %s) collected by %s", e.Data["artifact"], e.Data["label"], e.Data["origin"], e.Data["tool"], e.Data["digest"], e.By)
	case KindPlaybook:
		return fmt.Sprintf("guide %s started by %s", e.Data["playbook"], e.By)
	case KindStep:
		return fmt.Sprintf("step %s %s by %s", e.Data["step"], e.Data["state"], e.By)
	}
	return e.Kind
}

func sortItems(items []Item) {
	sort.SliceStable(items, func(i, j int) bool { return items[i].At.Before(items[j].At) })
}

// Bundle is the export of a case: its state, history and artifacts, with
// their digests; Digest is the SHA-256 of the bundle with Digest empty.
type Bundle struct {
	Case      Case             `json:"case"`
	Artifacts []BundleArtifact `json:"artifacts"`
	Exported  time.Time        `json:"exported"`
	By        string           `json:"by"`
	Digest    string           `json:"digest"`
}

// BundleArtifact is one artifact and its content.
type BundleArtifact struct {
	Artifact
	Content json.RawMessage `json:"content"`
}

// Export builds the bundle of a case, every artifact verified; the export
// (who, bundle digest) is journaled and recorded before the bundle is
// returned. A case with a broken artifact cannot be exported.
func (b *Book) Export(ctx context.Context, id, who string) (Bundle, error) {
	if who == "" {
		return Bundle{}, fmt.Errorf("%w: who exports is required", ErrInvalid)
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	c, err := b.caseFor(id, false)
	if err != nil {
		return Bundle{}, err
	}
	if len(c.History) >= MaxEntries {
		return Bundle{}, fmt.Errorf("%w: %d entries in the case", ErrFull, MaxEntries)
	}
	bundle := Bundle{Case: cloneCase(c), Artifacts: []BundleArtifact{}, Exported: b.cfg.Clock.Now().UTC(), By: who}
	for _, a := range c.Artifacts {
		raw, err := b.checked(a)
		if err != nil {
			return Bundle{}, err
		}
		bundle.Artifacts = append(bundle.Artifacts, BundleArtifact{Artifact: a, Content: raw})
	}
	canon, err := json.Marshal(bundle)
	if err != nil {
		return Bundle{}, err
	}
	sum := sha256.Sum256(canon)
	bundle.Digest = hex.EncodeToString(sum[:])
	data := map[string]string{"bundle_digest": bundle.Digest, "artifacts": strconv.Itoa(len(bundle.Artifacts))}
	if err := b.record(ctx, b.entry(c, id, KindExported, who, data), data); err != nil {
		return Bundle{}, err
	}
	return bundle, nil
}

// VerifyBundle checks a bundle on its own: its digest and the digest of
// each artifact (for whoever receives an export).
func VerifyBundle(raw []byte) error {
	var bd Bundle
	if err := json.Unmarshal(raw, &bd); err != nil {
		return fmt.Errorf("%w: bundle unreadable", ErrIntegrity)
	}
	want := bd.Digest
	bd.Digest = ""
	canon, err := json.Marshal(bd)
	if err != nil {
		return err
	}
	if s := sha256.Sum256(canon); hex.EncodeToString(s[:]) != want {
		return fmt.Errorf("%w: bundle digest does not match", ErrIntegrity)
	}
	for _, a := range bd.Artifacts {
		s := sha256.Sum256(a.Content)
		if hex.EncodeToString(s[:]) != a.Digest {
			return fmt.Errorf("%w: artifact %s does not match its digest", ErrIntegrity, a.ID)
		}
	}
	return nil
}
