// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package ctl

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/SamGhosted/SENTINEL/ghost/internal/approval"
	"github.com/SamGhosted/SENTINEL/ghost/internal/pqsig"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/detect"
	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/monitor"
	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/notify"
	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/respond"
	"github.com/SamGhosted/SENTINEL/ghost/internal/mandate"
	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
	"github.com/SamGhosted/SENTINEL/ghost/internal/modules"
	"github.com/SamGhosted/SENTINEL/ghost/internal/policy"
	"github.com/SamGhosted/SENTINEL/ghost/internal/vulnprio"
)

const (
	// WorldFile, SignersFile, MandatesDir, KillFile and SocketFile are the
	// names of the state inside the data directory.
	WorldFile   = "world.json"
	SignersFile = "signers.json"
	MandatesDir = "mandates"
	KillFile    = "kill.jsonl"
	SocketFile  = "ghostd.sock"
	SignerDir   = "signers"

	maxStateFile = 1 << 20
)

var idRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

// ValidID reports whether s may be used as an identifier that becomes part of
// a file name (mandate, key).
func ValidID(s string) bool { return idRE.MatchString(s) }

// World is the development decision data other than mandates: the assets,
// their ownership, who may operate and approve. It is read from world.json
// when the server starts (the v0 stores are in memory).
//
// Ownership proofs declared here are a development shortcut: they are stamped
// as verified when the server starts and expire after ProofTTLHours. The
// ownership package that produces real proofs is not wired in yet.
type World struct {
	Assets    []WorldAsset    `json:"assets"`
	Proofs    []WorldProof    `json:"proofs"`
	Operators []WorldMember   `json:"operators"`
	Approvers []WorldApprover `json:"approvers"`
	// LocalUsers binds Linux accounts (UID of the control socket's peer,
	// read from the kernel) to GHOST subjects. When set, -as must match the
	// caller's account. Linux only; needs SocketGroupID.
	LocalUsers []WorldLocalUser `json:"local_users,omitempty"`
	// ConsoleDelegates declares the Linux account of the GHOST web console
	// and the exact subjects it may act for: people it authenticated itself
	// (password and TOTP). A connection from that account must name one of
	// those subjects; any other identity is refused. Requires local_users.
	ConsoleDelegates []WorldConsoleDelegate `json:"console_delegates,omitempty"`
	// ApprovalKeys registers the approvers' Ed25519 public keys: with them,
	// approvals are signed and verified, and L4/L5 become available.
	ApprovalKeys []WorldApprovalKey `json:"approval_keys,omitempty"`
	// SocketGroupID opens the control socket to this group (mode 0660) so
	// that several operators, each with their own Linux account, share it.
	SocketGroupID  *uint32             `json:"socket_group_id,omitempty"`
	Notifications  []WorldNotification `json:"notifications"`   // SOC / client officer warned before an L3 campaign
	Presence       []WorldPresence     `json:"presence"`        // responsible person present for a maintenance window (§12.2)
	Resolve        map[string][]string `json:"resolve"`         // fixed addresses, bypassing DNS
	InstanceAdmins []string            `json:"instance_admins"` // may engage the instance-wide stop
	ProofTTLHours  int                 `json:"proof_ttl_hours"` // default 24, at most 720
	// Modules enabled on this instance (D21): "red", "blue". Absent = red
	// only; an explicit empty list = base only. Unknown names are refused.
	Modules []string `json:"modules"`
	// Approval validity set by the instance administrator (D17), in minutes.
	// Zero keeps the ceiling; values above it are refused at load.
	ApprovalL3Minutes int `json:"approval_l3_minutes"` // at most 1440 (24 h)
	ApprovalL4Minutes int `json:"approval_l4_minutes"` // at most 1440 (24 h)
	ApprovalL5Minutes int `json:"approval_l5_minutes"` // at most 240 (4 h)
	// Blue configures the monitoring of the blue module (D18). It is read
	// only when the module is enabled; otherwise the server warns that it is
	// ignored. It is checked at load either way.
	Blue *WorldBlue `json:"blue,omitempty"`
	// OOB turns on the per-instance out-of-band collector (D61/D62): the
	// receiver that confirms a blind interaction correlated to a request.
	// Absent: off.
	OOB *WorldOOB `json:"oob,omitempty"`
}

// WorldOOB configures the out-of-band collector
// (docs/ghost/COLLECTEUR-HORS-BANDE.md). The domain is the single instance
// witness domain declared to the instance; the receivers listen only on the
// addresses given (a listener that cannot open fails the start, fail closed).
type WorldOOB struct {
	Domain     string `json:"domain"`                // the instance witness domain, e.g. "oob.inst.example"
	DNSAddr    string `json:"dns_addr,omitempty"`    // UDP bind for the DNS receiver, e.g. ":53"
	HTTPAddr   string `json:"http_addr,omitempty"`   // TCP bind for the HTTP receiver, e.g. ":80"
	HTTPS      bool   `json:"https,omitempty"`       // the HTTP receiver answers as https (behind TLS termination)
	TTLMinutes int    `json:"ttl_minutes,omitempty"` // witness lifetime; 0 = collector default; at most 1440
}

// WorldBlue declares the monitoring sources and bounds. Zero values keep the
// defaults; values above the ceilings are refused at load.
type WorldBlue struct {
	Sources                  []WorldBlueSource `json:"sources"`
	CorrelationWindowMinutes int               `json:"correlation_window_minutes"` // default 15, at most 1440
	MaxEventAgeMinutes       int               `json:"max_event_age_minutes"`      // default 1440, at most 10080
	// SilenceMinutes is how long a source may deliver nothing before a
	// visibility-loss alert: default 15, at most 10080 (sources may
	// override it).
	SilenceMinutes int `json:"silence_minutes,omitempty"`
	// Detection tunes the built-in rules (disable, thresholds, allowed
	// entities) and adds the administrator's own (palier C2).
	Detection *detect.Settings `json:"detection,omitempty"`
	// Response is the administrator's response playbook (palier C3):
	// which response GHOST prepares or submits for which detection rule,
	// among the modes GHOST offers. Absent: no response is ever planned.
	Response *respond.Settings `json:"response,omitempty"`
	// Store configures the durable event store (palier D1); on by default.
	Store *WorldBlueStore `json:"store,omitempty"`
	// Notify routes the journaled alerts to the people on duty (palier
	// D8); the channels and their secrets come from the environment.
	Notify *WorldBlueNotify `json:"notify,omitempty"`
	// Analysts restricts what each identity reads to its organizations
	// (palier D8, multi-client). Absent: no restriction (single client).
	Analysts []WorldAnalyst `json:"analysts,omitempty"`
	// MaxSeries bounds the time series of the network operations view
	// (E4; 0: 2048, each about 20 KiB).
	MaxSeries int `json:"max_series,omitempty"`
	// OnCall is the on-call rota (E9); the console may replace it (kept in
	// the data directory).
	OnCall *notify.Rota `json:"oncall,omitempty"`
	// Capacity declares the continuous capability probes (B40).
	Capacity *WorldCapacity `json:"capacity,omitempty"`
}

// WorldBlueNotify lists the notification routes.
type WorldBlueNotify struct {
	// Timezone is the IANA time zone of the route windows (E9; default UTC).
	Timezone string         `json:"timezone,omitempty"`
	Routes   []notify.Route `json:"routes"`
}

// WorldAnalyst binds an identity to the organizations it may read.
type WorldAnalyst struct {
	Subject string   `json:"subject"`
	Orgs    []string `json:"orgs"`
}

// responseSettings validates the playbook against the detection rules in
// use. Nil when no response is configured.
func (b *WorldBlue) responseSettings() (*respond.Settings, error) {
	if b.Response == nil {
		return nil, nil
	}
	rs, err := b.ruleset()
	if err != nil {
		return nil, err
	}
	known := map[string]bool{}
	for _, r := range rs.Rules {
		known[r.ID] = true
	}
	v, err := b.Response.Validate(known)
	if err != nil {
		return nil, fmt.Errorf("world: blue: %w", err)
	}
	return &v, nil
}

// WorldBlueSource declares one source: the organization and mandate it
// reports for, and its budget (records per second, burst).
type WorldBlueSource struct {
	ID            string `json:"id"`
	Org           string `json:"org"`
	Mandate       string `json:"mandate"`
	RatePerSecond int    `json:"rate_per_second,omitempty"`
	Burst         int    `json:"burst,omitempty"`
	// SilenceMinutes is how long the source may deliver nothing before a
	// visibility-loss alert (0: the blue section's silence_minutes).
	SilenceMinutes int `json:"silence_minutes,omitempty"`
}

// silence returns the default silence delay and the per-source ones.
func (b *WorldBlue) silence() (time.Duration, map[string]time.Duration) {
	per := map[string]time.Duration{}
	for _, s := range b.Sources {
		if s.SilenceMinutes > 0 {
			per[s.ID] = time.Duration(s.SilenceMinutes) * time.Minute
		}
	}
	return time.Duration(b.SilenceMinutes) * time.Minute, per
}

// specs converts the declared sources.
func (b *WorldBlue) specs() []monitor.SourceSpec {
	out := make([]monitor.SourceSpec, 0, len(b.Sources))
	for _, s := range b.Sources {
		out = append(out, monitor.SourceSpec{ID: s.ID, Org: s.Org, MandateID: s.Mandate, RatePerSecond: s.RatePerSecond, Burst: s.Burst})
	}
	return out
}

// ruleset builds the detection rules: the built-in catalogue as tuned.
func (b *WorldBlue) ruleset() (detect.Ruleset, error) {
	s := detect.Settings{}
	if b.Detection != nil {
		s = *b.Detection
	}
	rs, err := s.Build()
	if err != nil {
		return detect.Ruleset{}, fmt.Errorf("world: blue: %w", err)
	}
	return rs, nil
}

// check validates the blue section.
func (b *WorldBlue) check() error {
	if _, err := b.ruleset(); err != nil {
		return err
	}
	if _, err := b.responseSettings(); err != nil {
		return err
	}
	if b.Store != nil {
		if err := b.Store.check(); err != nil {
			return err
		}
	}
	if b.CorrelationWindowMinutes < 0 || b.CorrelationWindowMinutes > int(monitor.MaxWindow/time.Minute) {
		return fmt.Errorf("world: blue: correlation_window_minutes must be between 1 and %d (0 keeps the default)", int(monitor.MaxWindow/time.Minute))
	}
	if b.MaxEventAgeMinutes < 0 || b.MaxEventAgeMinutes > int(monitor.MaxAgeCeiling/time.Minute) {
		return fmt.Errorf("world: blue: max_event_age_minutes must be between 1 and %d (0 keeps the default)", int(monitor.MaxAgeCeiling/time.Minute))
	}
	maxSilence := int(detect.MaxSilenceAfter / time.Minute)
	if b.SilenceMinutes < 0 || b.SilenceMinutes > maxSilence {
		return fmt.Errorf("world: blue: silence_minutes must be between 1 and %d (0 keeps the default)", maxSilence)
	}
	for _, src := range b.Sources {
		if src.SilenceMinutes < 0 || src.SilenceMinutes > maxSilence {
			return fmt.Errorf("world: blue: source %q: silence_minutes must be between 1 and %d (0 keeps the default)", src.ID, maxSilence)
		}
	}
	seen := map[string]bool{}
	for _, s := range b.specs() {
		if err := monitor.CheckSourceSpec(s); err != nil {
			return fmt.Errorf("world: blue: %w", err)
		}
		if seen[s.ID] {
			return fmt.Errorf("world: blue: source %q declared twice", s.ID)
		}
		seen[s.ID] = true
	}
	return nil
}

type WorldAsset struct {
	ID         string          `json:"id"`
	Org        string          `json:"org"`
	Kind       model.AssetKind `json:"kind"`
	Identifier string          `json:"identifier"`
	Fragile    bool            `json:"fragile,omitempty"`
	// Preproduction: holds no real data, so L5 active validation is allowed
	// on it (decision D57). A production asset never reaches L5.
	Preproduction bool `json:"preproduction,omitempty"`
	// Business profile for the risk score (E31): criticality (high/low/""),
	// the most sensitive data the asset holds, and whether it faces the
	// Internet. Optional; declared by the administrator.
	Criticality    string `json:"criticality,omitempty"`
	DataClass      string `json:"data_class,omitempty"`
	InternetFacing bool   `json:"internet_facing,omitempty"`
}

type WorldProof struct {
	Asset  string            `json:"asset"`
	Method model.ProofMethod `json:"method,omitempty"` // default dns_txt
}

type WorldMember struct {
	Mandate string `json:"mandate"`
	Subject string `json:"subject"`
}

// WorldNotification declares that the SOC (kind "soc", default) or a client
// officer (kind "client_officer", blind tests) was warned of a campaign
// (§12.1). A request names its campaign in Params["campaign"].
//
// A notification must carry the announced techniques and dates (§12.1):
// without them it is only a bare flag, which no longer opens L3 (the decision
// point judges each request against the announced frame).
type WorldNotification struct {
	Mandate    string    `json:"mandate"`
	Campaign   string    `json:"campaign"`
	Kind       string    `json:"kind,omitempty"`
	Techniques []string  `json:"techniques,omitempty"`
	NotBefore  time.Time `json:"not_before,omitempty"`
	NotAfter   time.Time `json:"not_after,omitempty"`
}

func (n WorldNotification) framed() bool {
	return len(n.Techniques) > 0 || !n.NotBefore.IsZero() || !n.NotAfter.IsZero()
}

// WorldPresence records that the person responsible for a fragile system was
// present on the client's side for one maintenance window of a mandate, from
// From to Until (§12.2).
type WorldPresence struct {
	Mandate     string    `json:"mandate"`
	Window      string    `json:"window"`
	Responsible string    `json:"responsible"`
	From        time.Time `json:"from"`
	Until       time.Time `json:"until"`
}

type WorldApprover struct {
	Mandate string `json:"mandate"`
	Subject string `json:"subject"`
	Role    string `json:"role"` // "provider" or "client"
}

// checkPrivate refuses a state file (or directory) that another local user
// could have written: a symbolic link, anything but a regular file (or a
// directory when dir is true), or a mode writable by the group or others.
// These files decide the scope (world.json), who may sign mandates
// (signers.json), the mandates and the stops (kill.jsonl).
func checkPrivate(path string, dir bool) error {
	fi, err := os.Lstat(path)
	if err != nil {
		return err
	}
	switch {
	case fi.Mode()&os.ModeSymlink != 0:
		return fmt.Errorf("%s: a symbolic link is refused for a state file", path)
	case dir && !fi.IsDir(), !dir && !fi.Mode().IsRegular():
		return fmt.Errorf("%s: unexpected file type", path)
	case runtime.GOOS != "windows" && fi.Mode().Perm()&0o022 != 0:
		return fmt.Errorf("%s: writable by other users (mode %v); restrict it (chmod go-w)", path, fi.Mode().Perm())
	}
	return nil
}

// readState reads a state file of the data directory after checkPrivate.
func readState(path string) ([]byte, error) {
	if err := checkPrivate(path, false); err != nil {
		return nil, err
	}
	return readBounded(path)
}

// readBounded reads a file of at most maxStateFile bytes.
func readBounded(path string) ([]byte, error) {
	f, err := os.Open(path) // #nosec G304 -- operator's data directory
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	b, err := io.ReadAll(io.LimitReader(f, maxStateFile+1))
	if err == nil && len(b) > maxStateFile {
		err = fmt.Errorf("%s: larger than %d bytes", filepath.Base(path), maxStateFile)
	}
	return b, err
}

func strictDecode(b []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("unexpected data after the JSON value")
	}
	return nil
}

// LoadWorld reads path. A missing file is an empty world: nothing is in
// scope, so every request is refused.
func LoadWorld(path string) (World, error) {
	b, err := readState(path)
	if errors.Is(err, os.ErrNotExist) {
		return World{}, nil
	}
	if err != nil {
		return World{}, err
	}
	var w World
	if err := strictDecode(b, &w); err != nil {
		return World{}, fmt.Errorf("%s: %w", filepath.Base(path), err)
	}
	return w, nil
}

// maxProofTTLHours bounds the lifetime of a declared proof (30 days).
const maxProofTTLHours = int(policy.MaxProofTTL / time.Hour)

// Durations returns the administrator's expiry durations (D17). Call it after
// the world has been checked (Apply does); it does not validate.
// BusinessProfiles maps each asset identifier to its business profile for
// the risk score (E31). Assets with no declared profile are omitted.
func (w World) BusinessProfiles() map[string]vulnprio.BusinessProfile {
	out := map[string]vulnprio.BusinessProfile{}
	for _, a := range w.Assets {
		if a.Criticality == "" && a.DataClass == "" && !a.InternetFacing {
			continue
		}
		out[a.Identifier] = vulnprio.BusinessProfile{
			Criticality: a.Criticality, DataClass: a.DataClass, InternetFacing: a.InternetFacing,
		}
	}
	return out
}

func (w World) Durations() policy.Durations {
	m := func(n int) time.Duration { return time.Duration(n) * time.Minute }
	return policy.Durations{
		ApprovalL3: m(w.ApprovalL3Minutes), ApprovalL4: m(w.ApprovalL4Minutes), ApprovalL5: m(w.ApprovalL5Minutes),
		ProofTTL: time.Duration(w.ProofTTLHours) * time.Hour,
	}
}

// Apply checks the whole world, then fills the decision stores. now stamps
// the declared proofs. Anything malformed is refused at load, not discovered
// at the first request.
func (w World) Apply(s *policy.MemStore, now time.Time) error {
	if err := w.check(); err != nil {
		return err
	}
	ttl := w.Durations().Proof()
	for _, a := range w.Assets {
		s.PutAsset(model.Asset{ID: a.ID, OrgID: a.Org, Kind: a.Kind, Identifier: a.Identifier, Fragile: a.Fragile, Preproduction: a.Preproduction})
	}
	for _, p := range w.Proofs {
		method := p.Method
		if method == "" {
			method = model.ProofDNSTXT
		}
		s.PutProof(model.OwnershipProof{AssetID: p.Asset, Method: method, VerifiedAt: now, ExpiresAt: now.Add(ttl), Valid: true})
	}
	for _, o := range w.Operators {
		s.AddOperator(o.Mandate, o.Subject)
	}
	for _, a := range w.Approvers {
		role := policy.ProviderApprover
		if a.Role == "client" {
			role = policy.ClientApprover
		}
		s.AddApprover(a.Mandate, a.Subject, role)
	}
	for _, n := range w.Notifications {
		kind := policy.NotifySOC
		if n.Kind == "client_officer" {
			kind = policy.NotifyClientOfficer
		}
		if n.framed() {
			s.RecordCampaignNotification(model.Campaign{
				ID: n.Campaign, MandateID: n.Mandate, Techniques: n.Techniques, NotBefore: n.NotBefore, NotAfter: n.NotAfter,
			}, kind)
		} else {
			s.RecordNotification(n.Mandate, n.Campaign, kind)
		}
	}
	for _, p := range w.Presence {
		s.RecordPresence(p.Mandate, p.Window, p.Responsible, p.From, p.Until)
	}
	return nil
}

func validSubject(s string) bool {
	_, ok := policy.NormalizeSubject(s)
	return ok
}

// check validates every entry of the world.
func (w World) check() error {
	if len(w.LocalUsers) > 0 {
		if runtime.GOOS != "linux" {
			return errors.New("world: local_users authentication currently requires Linux Unix peer credentials")
		}
		if w.SocketGroupID == nil || *w.SocketGroupID == 0 {
			return errors.New("world: local_users requires a non-zero socket_group_id for group-restricted socket access")
		}
		if uint64(*w.SocketGroupID) > uint64(^uint(0)>>1) {
			return errors.New("world: socket_group_id is outside this platform's supported range")
		}
	} else if w.SocketGroupID != nil {
		return errors.New("world: socket_group_id requires local_users authentication")
	}
	if len(w.ConsoleDelegates) > 0 && len(w.LocalUsers) == 0 {
		return errors.New("world: console_delegates requires local_users authentication (without it every identity is only declared)")
	}
	localUIDs := map[uint32]bool{}
	for _, u := range w.LocalUsers {
		localUIDs[u.UID] = true
	}
	seenDelegates := map[uint32]bool{}
	for _, d := range w.ConsoleDelegates {
		if localUIDs[d.UID] || seenDelegates[d.UID] {
			return fmt.Errorf("world: console delegate uid %d is also a local user or listed twice", d.UID)
		}
		seenDelegates[d.UID] = true
		if len(d.Subjects) == 0 {
			return fmt.Errorf("world: console delegate uid %d lists no subject", d.UID)
		}
		seen := map[string]bool{}
		for _, sub := range d.Subjects {
			n, ok := policy.NormalizeSubject(sub)
			if !ok || seen[n] {
				return fmt.Errorf("world: console delegate uid %d: invalid or repeated subject %q", d.UID, sub)
			}
			seen[n] = true
		}
	}
	seenApprovalKeys := map[string]bool{}
	for _, k := range w.ApprovalKeys {
		if !validSubject(k.Subject) || !ValidID(k.KeyID) {
			return errors.New("world: an approval key needs a valid subject and key_id")
		}
		id, ok := policy.NormalizeSubject(k.Subject)
		if !ok {
			return errors.New("world: invalid approval key subject")
		}
		pair := id + "\x00" + k.KeyID
		if seenApprovalKeys[pair] {
			return fmt.Errorf("world: duplicate approval key %q for %q", k.KeyID, id)
		}
		seenApprovalKeys[pair] = true
		pub, err := base64.StdEncoding.DecodeString(k.PublicKey)
		if err != nil || !pqsig.ValidPublicKey(pub) {
			return fmt.Errorf("world: approval key %q must be a base64 Ed25519 public key", k.KeyID)
		}
	}
	seenUID, seenSubject := map[uint32]bool{}, map[string]bool{}
	for _, u := range w.LocalUsers {
		subject, ok := policy.NormalizeSubject(u.Subject)
		if !ok {
			return errors.New("world: a local user needs a valid subject")
		}
		if seenUID[u.UID] {
			return fmt.Errorf("world: duplicate local user uid %d", u.UID)
		}
		if seenSubject[subject] {
			return fmt.Errorf("world: duplicate local user subject %q", subject)
		}
		seenUID[u.UID], seenSubject[subject] = true, true
	}
	if _, err := modules.Parse(w.Modules); err != nil {
		return fmt.Errorf("world: %w", err)
	}
	if w.Blue != nil {
		if err := w.Blue.check(); err != nil {
			return err
		}
	}
	if w.OOB != nil {
		if strings.TrimSpace(w.OOB.Domain) == "" {
			return errors.New("world: oob requires a domain (the instance witness domain)")
		}
		if w.OOB.TTLMinutes < 0 || w.OOB.TTLMinutes > 1440 {
			return errors.New("world: oob ttl_minutes must be between 0 and 1440 (0 keeps the collector default)")
		}
	}
	if w.ProofTTLHours < 0 || w.ProofTTLHours > maxProofTTLHours {
		return fmt.Errorf("world: proof_ttl_hours must be between 1 and %d (0 keeps the default)", maxProofTTLHours)
	}
	// Check the raw integers first: converting an absurd value to a Duration
	// could overflow into the valid range.
	for name, c := range map[string]struct{ v, max int }{
		"approval_l3_minutes": {w.ApprovalL3Minutes, int(policy.MaxApprovalAgeL3L4 / time.Minute)},
		"approval_l4_minutes": {w.ApprovalL4Minutes, int(policy.MaxApprovalAgeL3L4 / time.Minute)},
		"approval_l5_minutes": {w.ApprovalL5Minutes, int(policy.MaxApprovalAgeL5 / time.Minute)},
	} {
		if c.v < 0 || c.v > c.max {
			return fmt.Errorf("world: %s must be between 1 and %d (0 keeps the maximum)", name, c.max)
		}
	}
	if err := w.Durations().Validate(); err != nil {
		return fmt.Errorf("world: %w", err)
	}
	known := map[string]bool{}
	for _, a := range w.Assets {
		if !ValidID(a.ID) || !ValidID(a.Org) || a.Identifier == "" {
			return errors.New("world: an asset needs id, org (letters, digits, '.', '_' or '-') and identifier")
		}
		if known[a.ID] {
			return fmt.Errorf("world: duplicate asset %q", a.ID)
		}
		known[a.ID] = true
		n, err := policy.NormalizeTarget(a.Identifier)
		if err != nil {
			return fmt.Errorf("world: asset %q: malformed identifier", a.ID)
		}
		_, prefixErr := netip.ParsePrefix(n)
		switch a.Kind {
		case model.AssetIPRange:
			if prefixErr != nil {
				return fmt.Errorf("world: asset %q: an ip_range is a CIDR prefix", a.ID)
			}
		case model.AssetDomain, model.AssetWebsite, model.AssetHost:
			if prefixErr == nil {
				return fmt.Errorf("world: asset %q: a range must be declared as ip_range", a.ID)
			}
		case model.AssetCloud, model.AssetRepository:
		default:
			return fmt.Errorf("world: asset %q: unknown kind %q", a.ID, a.Kind)
		}
	}
	for _, p := range w.Proofs {
		if !known[p.Asset] {
			return fmt.Errorf("world: proof for unknown asset %q", p.Asset)
		}
		switch p.Method {
		case "", model.ProofDNSTXT, model.ProofWellKnown, model.ProofAttested:
		default:
			return fmt.Errorf("world: unknown proof method %q", p.Method)
		}
	}
	for _, o := range w.Operators {
		if o.Mandate == "" || !validSubject(o.Subject) {
			return errors.New("world: an operator needs a mandate and a valid subject (printable ASCII, no space)")
		}
	}
	for _, a := range w.Approvers {
		if a.Mandate == "" || !validSubject(a.Subject) {
			return errors.New("world: an approver needs a mandate and a valid subject (printable ASCII, no space)")
		}
		if a.Role != "provider" && a.Role != "client" {
			return fmt.Errorf("world: approver role must be provider or client, not %q", a.Role)
		}
	}
	for _, n := range w.Notifications {
		if n.Mandate == "" || n.Campaign == "" {
			return errors.New("world: a notification needs mandate and campaign")
		}
		if n.Kind != "" && n.Kind != "soc" && n.Kind != "client_officer" {
			return fmt.Errorf("world: unknown notification kind %q", n.Kind)
		}
		if n.framed() {
			c := model.Campaign{ID: n.Campaign, MandateID: n.Mandate, Techniques: n.Techniques, NotBefore: n.NotBefore, NotAfter: n.NotAfter}
			if !c.ValidCampaign() {
				return fmt.Errorf("world: notification %q needs techniques and not_before before not_after", n.Campaign)
			}
		}
	}
	for _, p := range w.Presence {
		if p.Mandate == "" || p.Window == "" || p.Responsible == "" || !p.From.Before(p.Until) {
			return errors.New("world: a presence needs mandate, window, responsible and from before until")
		}
	}
	for _, a := range w.InstanceAdmins {
		if !validSubject(a) {
			return errors.New("world: invalid instance administrator")
		}
	}
	for name, addrs := range w.Resolve {
		n, err := policy.NormalizeTarget(name)
		if err != nil || strings.Contains(n, "/") {
			return fmt.Errorf("world: resolve: malformed name %q", truncate(name))
		}
		if len(addrs) == 0 {
			return fmt.Errorf("world: resolve: no address for %q", n)
		}
		for _, a := range addrs {
			ip, err := netip.ParseAddr(a)
			if err != nil || ip.Zone() != "" {
				return fmt.Errorf("world: resolve: %q is not an IP address", truncate(a))
			}
		}
	}
	return nil
}

// resolver answers from the fixed addresses of the world, then literal IP
// addresses, then DNS. Ranges and anything unresolved are refused (the
// decision point then denies, fail closed).
type resolver struct {
	static policy.StaticResolver
	net    *net.Resolver
}

func newResolver(fixed map[string][]string) resolver {
	st := policy.StaticResolver{}
	for name, addrs := range fixed {
		n, err := policy.NormalizeTarget(name)
		if err != nil {
			continue
		}
		st[n] = addrs
	}
	return resolver{static: st, net: net.DefaultResolver}
}

func (r resolver) Resolve(ctx context.Context, identifier string) ([]string, error) {
	if a, err := r.static.Resolve(ctx, identifier); err == nil {
		return a, nil
	}
	n, err := policy.NormalizeTarget(identifier)
	if err != nil || strings.Contains(n, "/") {
		return nil, policy.ErrNotFound
	}
	if ip, err := netip.ParseAddr(n); err == nil {
		return []string{ip.String()}, nil
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	ips, err := r.net.LookupNetIP(ctx, "ip", n)
	if err != nil || len(ips) == 0 {
		return nil, policy.ErrNotFound
	}
	out := make([]string, 0, len(ips))
	for _, ip := range ips {
		out = append(out, ip.Unmap().String())
	}
	return out, nil
}

// signerRecord is the file form of a registered signatory public key.
type signerRecord struct {
	Org       string `json:"org"`
	Signer    string `json:"signer"`
	KeyID     string `json:"key_id"`
	PublicKey string `json:"public_key"` // base64 of the 32-byte Ed25519 key
	Revoked   bool   `json:"revoked,omitempty"`
}

// SignerStore is the mandate.KeyStore of the server: public keys only,
// persisted in signers.json.
type SignerStore struct {
	path string
	mu   sync.Mutex
	recs []signerRecord
}

// OpenSigners loads (or starts) the signatory directory at path.
func OpenSigners(path string) (*SignerStore, error) {
	s := &SignerStore{path: path}
	b, err := readState(path)
	if errors.Is(err, os.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return nil, err
	}
	if err := strictDecode(b, &s.recs); err != nil {
		return nil, fmt.Errorf("%s: %w", filepath.Base(path), err)
	}
	return s, nil
}

func (s *SignerStore) SignerKey(_ context.Context, orgID, keyID string) (mandate.SignerKey, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, r := range s.recs {
		if r.Org != orgID || r.KeyID != keyID {
			continue
		}
		raw, err := base64.StdEncoding.DecodeString(r.PublicKey)
		if err != nil || !pqsig.ValidPublicKey(raw) {
			return mandate.SignerKey{}, errors.New("ctl: malformed signatory key")
		}
		return mandate.SignerKey{OrgID: r.Org, Signer: r.Signer, KeyID: r.KeyID, PublicKey: raw, Revoked: r.Revoked}, nil
	}
	return mandate.SignerKey{}, mandate.ErrKeyNotFound
}

// Add registers a key. Re-registering the same key is a no-op; a different
// key under an existing (org, key ID) is refused: a key is never replaced.
func (s *SignerStore) Add(org, signer, keyID string, pub ed25519.PublicKey) error {
	if org == "" || signer == "" || !ValidID(keyID) || !pqsig.ValidPublicKey(pub) {
		return errors.New("ctl: invalid signatory key")
	}
	enc := base64.StdEncoding.EncodeToString(pub)
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, r := range s.recs {
		if r.Org == org && r.KeyID == keyID {
			if r.PublicKey == enc && r.Signer == signer {
				return nil
			}
			return fmt.Errorf("ctl: key %q is already registered for organisation %q with other content", keyID, org)
		}
	}
	next := append(append([]signerRecord(nil), s.recs...), signerRecord{Org: org, Signer: signer, KeyID: keyID, PublicKey: enc})
	b, err := json.MarshalIndent(next, "", "  ")
	if err != nil {
		return err
	}
	if err := writeFileAtomic(s.path, append(b, '\n'), 0o600); err != nil {
		return err
	}
	s.recs = next
	return nil
}

// writeFileAtomic writes via a temporary file in the same directory, then
// renames: a reader never sees a partial file and a planted symlink is
// replaced, not followed.
func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer func() { _ = os.Remove(tmp) }()
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Chmod(perm); err != nil {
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
	return os.Rename(tmp, path)
}

// writeFileExclusive writes path only if it does not exist yet: the content is
// written and synced in a temporary file of the same directory, then linked
// to path (which fails when path exists), so a saved file is never replaced
// and a reader never sees a partial one.
func writeFileExclusive(path string, data []byte, perm os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer func() { _ = os.Remove(tmp) }()
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Chmod(perm); err != nil {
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
	if err := os.Link(tmp, path); err != nil {
		if errors.Is(err, os.ErrExist) {
			return fmt.Errorf("%s is already saved", filepath.Base(path))
		}
		return err
	}
	return nil
}

// WorldLocalUser binds one Linux account to a GHOST subject.
// WorldConsoleDelegate is one console allowed to act for listed subjects.
type WorldConsoleDelegate struct {
	UID      uint32   `json:"uid"`
	Subjects []string `json:"subjects"`
}

type WorldLocalUser struct {
	UID     uint32 `json:"uid"`
	Subject string `json:"subject"`
}

// WorldApprovalKey registers an approver's Ed25519 public key for approval
// signatures. Public keys belong in the instance's protected world.json;
// private keys stay with the approvers.
type WorldApprovalKey struct {
	Subject   string `json:"subject"`
	KeyID     string `json:"key_id"`
	PublicKey string `json:"public_key"` // standard-base64 Ed25519 public key
}

// ApprovalKeyRegistry builds the verifier registry declared for this instance.
func (w World) ApprovalKeyRegistry() (*approval.MemKeyRegistry, error) {
	r := approval.NewMemKeyRegistry()
	for _, k := range w.ApprovalKeys {
		pub, err := base64.StdEncoding.DecodeString(k.PublicKey)
		if err != nil {
			return nil, fmt.Errorf("world: approval key %q: invalid base64 public key", k.KeyID)
		}
		subject, ok := policy.NormalizeSubject(k.Subject)
		if !ok {
			return nil, fmt.Errorf("world: approval key %q: invalid subject", k.KeyID)
		}
		if err := r.Add(subject, k.KeyID, ed25519.PublicKey(pub)); err != nil {
			return nil, fmt.Errorf("world: approval key %q: %w", k.KeyID, err)
		}
	}
	return r, nil
}
