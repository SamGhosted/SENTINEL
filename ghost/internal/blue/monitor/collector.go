// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package monitor

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strconv"
	"sync"
	"time"
)

// Clock is the time source (policy.Clock satisfies it). Injected for
// reproducible tests.
type Clock interface{ Now() time.Time }

// Sink receives accepted events, in Seq order, after their batch was
// journaled. Observe is called with the collector's lock held: it must be
// fast and must not call back into the collector.
type Sink interface{ Observe(Event) }

// JournalFunc writes one event to the audit ledger. It must return an error
// when the entry is not durably recorded: the collector then processes
// nothing (fail closed). actor is who delivered the batch.
type JournalFunc func(ctx context.Context, kind, mandateID, actor string, data map[string]string) error

// Ledger event kinds written by the collector.
const (
	JournalIngest        = "blue.ingest"
	JournalIngestRefused = "blue.ingest.refused"
)

// SourceSpec declares a source: the organization and mandate it reports for,
// and its budget. Zero budgets take the defaults.
type SourceSpec struct {
	ID            string
	Org           string
	MandateID     string
	RatePerSecond int // sustained records per second
	Burst         int // records accepted at once after a quiet period
}

// Budget defaults and ceilings.
const (
	DefaultRatePerSecond = 200
	DefaultBurst         = 2000
	MaxRatePerSecond     = 100_000
	MaxBurst             = 1_000_000

	DefaultMaxBatch  = 1000
	MaxBatchCeiling  = 10_000
	DefaultDedupSize = 1 << 16
)

var specIDRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

// Config configures a Collector.
type Config struct {
	Clock    Clock
	Limits   Limits
	Mandates MandateReader
	Assets   AssetReader
	Kill     KillSwitch
	Journal  JournalFunc
	Sinks    []Sink
	Sources  []SourceSpec
	// MaxBatch bounds the records of one batch (default 1000, at most
	// 10000); a larger batch is refused as a whole.
	MaxBatch int
	// DedupSize bounds the source event IDs remembered to drop replays
	// (default 65536 per source).
	DedupSize int
	// Store, when set, durably records every accepted batch after it is
	// journaled and before any sink sees it (palier D1). If it fails, the
	// batch is not processed and the collector's state is left as it was.
	Store BatchStore
	// StartSeq is the last event number already used (the store's, after a
	// restart): numbering resumes after it.
	StartSeq uint64
	// QuarantineSize bounds the refused records kept per source for
	// operators (default 64, at most 1024; see quarantine.go).
	QuarantineSize int
}

// BatchStore durably records accepted events, in Seq order. Append must
// return an error unless every event is recorded.
type BatchStore interface {
	Append(ctx context.Context, events []Event) error
}

// JournalIngestUnstored records a journaled batch the store refused: it was
// not processed, and the source may deliver it again.
const JournalIngestUnstored = "blue.ingest.unstored"

// ErrNotStored refuses a batch the store could not record.
var ErrNotStored = errors.New("monitor: batch not stored, nothing processed")

var (
	// ErrBatchTooLarge refuses a batch above Config.MaxBatch.
	ErrBatchTooLarge = errors.New("monitor: batch too large")
	// ErrRefusalNotJournaled accompanies a refusal the ledger did not record.
	ErrRefusalNotJournaled = errors.New("monitor: refusal not journaled")
)

// Collector validates, attributes and dispatches the records of its
// declared sources.
type Collector struct {
	cfg     Config
	lim     Limits
	sources map[string]*sourceState

	mu  sync.Mutex
	seq uint64
}

type sourceState struct {
	spec SourceSpec

	// token bucket on the GHOST clock
	tokens float64
	last   time.Time

	// bounded memory of recent source event IDs (FIFO eviction)
	seen  map[string]bool
	order []string
	next  int

	stats SourceStats

	quarantine []Quarantined
}

// SourceStats are the running counters of one source.
type SourceStats struct {
	Source         string            `json:"source"`
	Org            string            `json:"org"`
	Mandate        string            `json:"mandate"`
	Batches        uint64            `json:"batches"`
	BatchesRefused uint64            `json:"batches_refused"`
	Received       uint64            `json:"received"`
	Accepted       uint64            `json:"accepted"`
	Rejected       map[Reason]uint64 `json:"rejected"`
	LastBatch      time.Time         `json:"last_batch,omitempty"`
	// Hosts is what the source last said about each host (coverage, B14),
	// bounded at MaxHostsPerSource (the oldest host is dropped).
	Hosts map[string]HostSeen `json:"hosts,omitempty"`
}

// HostSeen is the telemetry a source carries for one host.
type HostSeen struct {
	LastEvent time.Time `json:"last_event"`
	// Heartbeat and CollectLagSeconds come from a GHOST agent's heartbeat.
	Heartbeat         time.Time `json:"heartbeat,omitempty"`
	CollectLagSeconds int64     `json:"collect_lag_seconds,omitempty"`
}

// MaxHostsPerSource bounds the hosts remembered per source.
const MaxHostsPerSource = 4096

func (st *SourceStats) seen(e Event, now time.Time) {
	if e.Host == "" {
		return
	}
	if st.Hosts == nil {
		st.Hosts = map[string]HostSeen{}
	}
	h, ok := st.Hosts[e.Host]
	if !ok && len(st.Hosts) >= MaxHostsPerSource {
		oldest, at := "", now
		for k, v := range st.Hosts {
			if v.LastEvent.Before(at) {
				oldest, at = k, v.LastEvent
			}
		}
		delete(st.Hosts, oldest)
	}
	h.LastEvent = now
	if e.Action == "agent.heartbeat" {
		h.Heartbeat = now
		h.CollectLagSeconds = -1
		if v, err := strconv.ParseInt(e.Attrs["collect_lag_seconds"], 10, 64); err == nil && v >= 0 {
			h.CollectLagSeconds = v
		}
	}
	st.Hosts[e.Host] = h
}

// BatchResult reports what happened to one batch.
type BatchResult struct {
	Source   string         `json:"source"`
	Received int            `json:"received"`
	Accepted int            `json:"accepted"`
	Rejected map[Reason]int `json:"rejected"`
	FirstSeq uint64         `json:"first_seq,omitempty"`
	LastSeq  uint64         `json:"last_seq,omitempty"`
	Digest   string         `json:"digest"`
}

// NewCollector checks the configuration. Every decision input is required:
// a collector without mandates, assets, kill switch or journal would run
// outside the authorization model.
func NewCollector(cfg Config) (*Collector, error) {
	if cfg.Clock == nil || cfg.Mandates == nil || cfg.Assets == nil || cfg.Kill == nil || cfg.Journal == nil {
		return nil, errors.New("monitor: Clock, Mandates, Assets, Kill and Journal are required")
	}
	if err := cfg.Limits.Validate(); err != nil {
		return nil, err
	}
	if cfg.MaxBatch == 0 {
		cfg.MaxBatch = DefaultMaxBatch
	}
	if cfg.MaxBatch < 0 || cfg.MaxBatch > MaxBatchCeiling {
		return nil, fmt.Errorf("monitor: batch size must be between 1 and %d", MaxBatchCeiling)
	}
	if cfg.DedupSize == 0 {
		cfg.DedupSize = DefaultDedupSize
	}
	if cfg.DedupSize < 0 || cfg.DedupSize > 1<<20 {
		return nil, errors.New("monitor: dedup size must be between 1 and 1048576")
	}
	if cfg.QuarantineSize == 0 {
		cfg.QuarantineSize = DefaultQuarantineSize
	}
	if cfg.QuarantineSize < 0 || cfg.QuarantineSize > MaxQuarantineSize {
		return nil, fmt.Errorf("monitor: quarantine size must be between 1 and %d", MaxQuarantineSize)
	}
	c := &Collector{cfg: cfg, lim: cfg.Limits.WithDefaults(), sources: map[string]*sourceState{}, seq: cfg.StartSeq}
	for _, s := range cfg.Sources {
		if err := CheckSourceSpec(s); err != nil {
			return nil, err
		}
		if _, dup := c.sources[s.ID]; dup {
			return nil, fmt.Errorf("monitor: source %q declared twice", s.ID)
		}
		if s.RatePerSecond == 0 {
			s.RatePerSecond = DefaultRatePerSecond
		}
		if s.Burst == 0 {
			s.Burst = DefaultBurst
		}
		c.sources[s.ID] = &sourceState{
			spec: s, tokens: float64(s.Burst), seen: map[string]bool{},
			stats: SourceStats{Source: s.ID, Org: s.Org, Mandate: s.MandateID, Rejected: map[Reason]uint64{}},
		}
	}
	return c, nil
}

// CheckSourceSpec validates a declaration (zero budgets mean defaults).
func CheckSourceSpec(s SourceSpec) error {
	switch {
	case !specIDRE.MatchString(s.ID):
		return fmt.Errorf("monitor: invalid source ID %q", s.ID)
	case !specIDRE.MatchString(s.Org) || !specIDRE.MatchString(s.MandateID):
		return fmt.Errorf("monitor: source %q needs a valid organization and mandate", s.ID)
	case s.RatePerSecond < 0 || s.RatePerSecond > MaxRatePerSecond:
		return fmt.Errorf("monitor: source %q: rate must be between 1 and %d per second", s.ID, MaxRatePerSecond)
	case s.Burst < 0 || s.Burst > MaxBurst:
		return fmt.Errorf("monitor: source %q: burst must be between 1 and %d", s.ID, MaxBurst)
	}
	return nil
}

// Sources lists the declared source IDs, sorted.
func (c *Collector) Sources() []string {
	out := make([]string, 0, len(c.sources))
	for id := range c.sources {
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}

// Ingest processes one batch delivered by sourceID on behalf of actor.
//
// The batch is refused as a whole (journaled, nothing processed) when the
// source is unknown, the batch too large, the mandate not active, or the kill
// switch engaged. Otherwise each record is accepted or refused on its own,
// the batch is journaled, and only then are the accepted events numbered and
// handed to the sinks. If the journal fails, the collector's state is left
// as it was: the same batch can be delivered again.
func (c *Collector) Ingest(ctx context.Context, sourceID, actor string, records [][]byte) (BatchResult, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	now := c.cfg.Clock.Now().UTC()
	src, ok := c.sources[sourceID]
	if !ok {
		return BatchResult{}, c.refuseBatch(ctx, nil, sourceID, actor, ErrUnknownSource)
	}
	if len(records) > c.cfg.MaxBatch {
		return BatchResult{}, c.refuseBatch(ctx, src, sourceID, actor, ErrBatchTooLarge)
	}
	sc, err := loadScope(ctx, src.spec, now, c.cfg.Mandates, c.cfg.Assets, c.cfg.Kill)
	if err != nil {
		return BatchResult{}, c.refuseBatch(ctx, src, sourceID, actor, err)
	}

	res := BatchResult{Source: sourceID, Received: len(records), Rejected: map[Reason]int{}, Digest: batchDigest(records)}
	// Tentative state: committed only once the batch is journaled.
	tokens := src.refill(now)
	batchIDs := map[string]bool{}
	var accepted []Event
	var refused []Quarantined
	reject := func(raw []byte, why Reason) {
		res.Rejected[why]++
		if q, ok := quarantined(raw, why, now); ok {
			refused = append(refused, q)
		}
	}
	for _, raw := range records {
		// The budget applies before decoding: a flood costs nothing to refuse.
		if tokens < 1 {
			reject(raw, ReasonRateLimited)
			continue
		}
		tokens--
		ev, err := Decode(raw, now, c.lim)
		if err != nil {
			reject(raw, ReasonOf(err))
			continue
		}
		assetID, why := sc.attribute(ev.Host)
		if why != "" {
			reject(raw, why)
			continue
		}
		if id := ev.SourceEventID; id != "" {
			if src.seen[id] || batchIDs[id] {
				reject(raw, ReasonDuplicate)
				continue
			}
			batchIDs[id] = true
		}
		ev.Source, ev.Org, ev.MandateID, ev.AssetID = sourceID, src.spec.Org, src.spec.MandateID, assetID
		accepted = append(accepted, ev)
	}
	res.Accepted = len(accepted)
	if res.Accepted > 0 {
		res.FirstSeq, res.LastSeq = c.seq+1, c.seq+uint64(res.Accepted)
	}

	data := map[string]string{
		"source": sourceID, "org": src.spec.Org,
		"received": strconv.Itoa(res.Received), "accepted": strconv.Itoa(res.Accepted),
		"digest": res.Digest,
	}
	if res.Accepted > 0 {
		data["first_seq"] = strconv.FormatUint(res.FirstSeq, 10)
		data["last_seq"] = strconv.FormatUint(res.LastSeq, 10)
	}
	for r, n := range res.Rejected {
		data["rejected."+string(r)] = strconv.Itoa(n)
	}
	if err := c.cfg.Journal(ctx, JournalIngest, src.spec.MandateID, actor, data); err != nil {
		return BatchResult{}, fmt.Errorf("monitor: batch not journaled, nothing processed: %w", err)
	}
	for i := range accepted {
		accepted[i].Seq = c.seq + uint64(i) + 1 // #nosec G115 -- i >= 0
	}
	if c.cfg.Store != nil && len(accepted) > 0 {
		if err := c.cfg.Store.Append(ctx, accepted); err != nil {
			jerr := c.cfg.Journal(ctx, JournalIngestUnstored, src.spec.MandateID, actor, map[string]string{
				"source": sourceID, "digest": res.Digest, "reason": "store refused the batch",
			})
			return BatchResult{}, errors.Join(fmt.Errorf("%w: %w", ErrNotStored, err), jerr)
		}
	}

	// Commit.
	src.tokens, src.last = tokens, now
	for _, ev := range accepted {
		if ev.SourceEventID != "" {
			src.remember(ev.SourceEventID, c.cfg.DedupSize)
		}
	}
	src.stats.Batches++
	src.stats.Received += count(res.Received)
	src.stats.Accepted += count(res.Accepted)
	for r, n := range res.Rejected {
		src.stats.Rejected[r] += count(n)
	}
	src.stats.LastBatch = now
	for i := range accepted {
		src.stats.seen(accepted[i], now)
	}
	src.keep(refused, c.cfg.QuarantineSize)
	for i := range accepted {
		c.seq = accepted[i].Seq
		for _, s := range c.cfg.Sinks {
			s.Observe(accepted[i])
		}
	}
	return res, nil
}

// refuseBatch journals a batch-level refusal and returns it. The source ID
// comes from the caller and is untrusted: it is journaled only if valid.
func (c *Collector) refuseBatch(ctx context.Context, src *sourceState, sourceID, actor string, reason error) error {
	data := map[string]string{"reason": reasonText(reason)}
	mandateID := ""
	if specIDRE.MatchString(sourceID) {
		data["source"] = sourceID
	} else {
		data["source"] = "(invalid)"
	}
	if src != nil {
		mandateID = src.spec.MandateID
		data["org"] = src.spec.Org
		src.stats.BatchesRefused++
	}
	if jerr := c.cfg.Journal(ctx, JournalIngestRefused, mandateID, actor, data); jerr != nil {
		return errors.Join(reason, fmt.Errorf("%w: %w", ErrRefusalNotJournaled, jerr))
	}
	return reason
}

// reasonText keeps store details (which may carry anything) out of the
// ledger: only the fixed refusal is recorded.
func reasonText(err error) string {
	for _, known := range []error{ErrUnknownSource, ErrBatchTooLarge, ErrMandateInactive, ErrStopped, ErrStore} {
		if errors.Is(err, known) {
			return known.Error()
		}
	}
	return "monitor: refused"
}

// count converts a record count, never negative, to a counter increment.
func count(n int) uint64 {
	if n < 0 {
		return 0
	}
	return uint64(n) // #nosec G115 -- n is checked non-negative
}

// refill returns the tokens available at now, without changing the state.
func (s *sourceState) refill(now time.Time) float64 {
	t := s.tokens
	if !s.last.IsZero() && now.After(s.last) {
		t += now.Sub(s.last).Seconds() * float64(s.spec.RatePerSecond)
	}
	if t > float64(s.spec.Burst) {
		t = float64(s.spec.Burst)
	}
	return t
}

// remember adds id to the bounded memory, evicting the oldest.
func (s *sourceState) remember(id string, size int) {
	if len(s.order) < size {
		s.order = append(s.order, id)
	} else {
		delete(s.seen, s.order[s.next])
		s.order[s.next] = id
		s.next = (s.next + 1) % size
	}
	s.seen[id] = true
}

// batchDigest is the SHA-256 over the length-prefixed records, so that two
// different splits of the same bytes never share a digest.
func batchDigest(records [][]byte) string {
	h := sha256.New()
	var n [8]byte
	for _, r := range records {
		binary.BigEndian.PutUint64(n[:], uint64(len(r)))
		h.Write(n[:])
		h.Write(r)
	}
	return hex.EncodeToString(h.Sum(nil))
}

// Stats returns a copy of every source's counters, sorted by source.
func (c *Collector) Stats() []SourceStats {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]SourceStats, 0, len(c.sources))
	for _, id := range c.Sources() {
		st := c.sources[id].stats
		rej := make(map[Reason]uint64, len(st.Rejected))
		for k, v := range st.Rejected {
			rej[k] = v
		}
		st.Rejected = rej
		if st.Hosts != nil {
			hs := make(map[string]HostSeen, len(st.Hosts))
			for k, v := range st.Hosts {
				hs[k] = v
			}
			st.Hosts = hs
		}
		out = append(out, st)
	}
	return out
}

// Run pulls src until it is exhausted (nil), ctx ends, or a failure that
// must stop collection: an undeclared source, or a decision store or the
// ledger unavailable (fail closed). A batch refused because the mandate is
// inactive or stopped is journaled and dropped, and collection goes on.
func (c *Collector) Run(ctx context.Context, src Source) error {
	actor := "source:" + src.ID()
	for {
		batch, err := src.Next(ctx)
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		if _, err := c.Ingest(ctx, src.ID(), actor, batch); err != nil {
			droppable := errors.Is(err, ErrMandateInactive) || errors.Is(err, ErrStopped) || errors.Is(err, ErrBatchTooLarge)
			if droppable && !errors.Is(err, ErrRefusalNotJournaled) {
				continue
			}
			return err
		}
	}
}
