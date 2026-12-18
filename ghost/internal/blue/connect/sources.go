// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package connect

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/SamGhosted/SENTINEL/ghost/internal/connsdk"
	"github.com/SamGhosted/SENTINEL/ghost/internal/pqtls"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"sync/atomic"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/monitor"
)

// Sleep waits d or until ctx ends; injected in tests.
type Sleep func(ctx context.Context, d time.Duration) error

func realSleep(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// FileConfig configures a file connector: a JSON Lines (or syslog lines)
// file written by a forwarder, followed as it grows.
type FileConfig struct {
	Source string
	Path   string
	Format Format
	Host   string // for flows
	Clock  monitor.Clock
	Poll   time.Duration // wait between reads when nothing is new (default 1 s)
	Sleep  Sleep
	// Once stops at the end of the file (io.EOF) instead of following it:
	// a one-off import.
	Once bool
	// Resume is where a previous run stopped (Position): the file is read
	// from there if it is still the same file, from its start otherwise.
	Resume *FilePosition
}

// FilePosition is where a file connector stopped: the offset after the last
// line handed out, and a fingerprint of the file's first bytes that tells
// the same file from a replacement (rotation while the instance was down).
type FilePosition struct {
	Offset int64  `json:"offset"`
	FPLen  int    `json:"fp_len"`
	FP     string `json:"fp"` // hex SHA-256 of the first FPLen bytes
}

// fpMax bounds the fingerprinted prefix.
const fpMax = 1024

// File follows a file. A truncated or replaced (rotated) file is read again
// from its start.
type File struct {
	cfg     FileConfig
	adapt   Adapter
	f       *os.File
	r       *bufio.Reader
	offset  int64
	c       counters
	resumed int64 // offset resumed from (0: read from the start)
	// Rotation (A4): when the path names a new file, the old handle is
	// read to its end first (the lines written just before the rotation),
	// then the new file is opened. rotated: a rotation was seen; drained:
	// the old file was read to its end since.
	rotated, drained bool
	// Rotated counts the rotations followed.
	rotations uint64
}

// OpenFile checks the configuration; the file itself is opened on first
// read (it may not exist yet).
func OpenFile(cfg FileConfig) (*File, error) {
	a, ok := AdapterFor(cfg.Format)
	if !ok {
		return nil, fmt.Errorf("connect: unknown format %q", cfg.Format)
	}
	if cfg.Path == "" || cfg.Clock == nil {
		return nil, errors.New("connect: a file connector needs a path and a clock")
	}
	if cfg.Poll == 0 {
		cfg.Poll = time.Second
	}
	if cfg.Sleep == nil {
		cfg.Sleep = realSleep
	}
	return &File{cfg: cfg, adapt: a}, nil
}

func (f *File) ID() string   { return f.cfg.Source }
func (f *File) Stats() Stats { return f.c.snapshot() }

// Close releases the file.
func (f *File) Close() error {
	if f.f != nil {
		return f.f.Close()
	}
	return nil
}

// reopen opens the path again when it changed (rotation, truncation).
func (f *File) reopen() error {
	fi, err := os.Lstat(f.cfg.Path)
	if err != nil {
		return err
	}
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("connect: %s is not a regular file", f.cfg.Path)
	}
	if f.f != nil {
		cur, err := f.f.Stat()
		if err == nil && os.SameFile(cur, fi) && fi.Size() >= f.offset {
			return nil // same file, not truncated
		}
		if err == nil && !os.SameFile(cur, fi) && !f.drained {
			// Renamed or replaced: read what remains of the old file
			// first (it is still open), then switch.
			f.rotated = true
			return nil
		}
		// Truncated in place (copytruncate), or the old file drained: the
		// lines written between the last read and a truncation are lost,
		// which no reader can avoid (documented).
		_ = f.f.Close()
		f.f = nil
		if f.rotated {
			f.rotations++
		}
		f.rotated, f.drained = false, false
	}
	h, err := os.Open(f.cfg.Path) // #nosec G304 -- path chosen by the administrator
	if err != nil {
		return err
	}
	f.f, f.r, f.offset = h, bufio.NewReaderSize(h, 64<<10), 0
	if p := f.cfg.Resume; p != nil {
		f.cfg.Resume = nil // only for the file found at start-up
		if fingerprintMatches(h, *p) {
			if _, err := h.Seek(p.Offset, io.SeekStart); err != nil {
				return err
			}
			f.r.Reset(h)
			f.offset, f.resumed = p.Offset, p.Offset
		}
	}
	return nil
}

// fingerprint hashes the first n bytes of h.
func fingerprint(h *os.File, n int) (string, error) {
	buf := make([]byte, n)
	if _, err := h.ReadAt(buf, 0); err != nil && !(errors.Is(err, io.EOF) && n == 0) {
		return "", err
	}
	sum := sha256.Sum256(buf)
	return hex.EncodeToString(sum[:]), nil
}

func fingerprintMatches(h *os.File, p FilePosition) bool {
	fi, err := h.Stat()
	if err != nil || p.Offset <= 0 || p.Offset > fi.Size() || p.FPLen != int(min(p.Offset, fpMax)) {
		return false
	}
	fp, err := fingerprint(h, p.FPLen)
	return err == nil && fp == p.FP
}

// Position is where the lines handed out so far end; false before the file
// was opened. Saved after each batch, it is given back as Resume.
func (f *File) Position() (FilePosition, bool) {
	if f.f == nil {
		return FilePosition{}, false
	}
	n := int(min(f.offset, fpMax))
	fp, err := fingerprint(f.f, n)
	if err != nil {
		return FilePosition{}, false
	}
	return FilePosition{Offset: f.offset, FPLen: n, FP: fp}, true
}

// Rotations is the number of rotations followed (old file drained, new one
// opened).
func (f *File) Rotations() uint64 { return f.rotations }

// Resumed is the offset the file was resumed from (0: from its start).
func (f *File) Resumed() int64 { return f.resumed }

// Next returns the complete lines written since the last call, waiting for
// some when there are none.
func (f *File) Next(ctx context.Context) ([][]byte, error) {
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if err := f.reopen(); err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
		var batch [][]byte
		size := 0
		if f.f != nil {
			for len(batch) < MaxBatch && size < MaxBatchBytes {
				line, err := f.r.ReadSlice('\n')
				if errors.Is(err, bufio.ErrBufferFull) {
					// A line longer than the buffer: skip to its end.
					f.offset += int64(len(line))
					f.c.tooLong.Add(1)
					f.c.received.Add(1)
					batch = append(batch, []byte(`"record too long"`))
					for errors.Is(err, bufio.ErrBufferFull) {
						line, err = f.r.ReadSlice('\n')
						f.offset += int64(len(line))
					}
					continue
				}
				if err != nil && f.rotated && len(line) > 0 {
					// The old file of a rotation will not grow: its last
					// line, even without a newline, is complete.
					err = nil
				}
				if err != nil { // io.EOF: an incomplete last line waits
					if f.rotated {
						f.drained = true
					}
					if len(line) > 0 {
						if _, serr := f.f.Seek(f.offset, io.SeekStart); serr != nil {
							return nil, serr
						}
						f.r.Reset(f.f)
					}
					break
				}
				f.offset += int64(len(line))
				line = trimCR(bytes.TrimSuffix(line, []byte{'\n'}))
				if len(bytes.TrimSpace(line)) == 0 {
					continue
				}
				f.c.received.Add(1)
				out, ok := f.adapt(clip(line), Context{Now: f.cfg.Clock.Now().UTC(), Host: f.cfg.Host})
				if !ok {
					f.c.unread.Add(1)
					out = Convert(func([]byte, Context) ([]byte, bool) { return nil, false }, line, Context{})
				}
				batch = append(batch, out)
				size += len(out)
			}
		}
		if len(batch) > 0 {
			return batch, nil
		}
		if f.rotated && f.drained {
			if _, err := os.Lstat(f.cfg.Path); err == nil {
				continue // switch to the new file without waiting
			}
		}
		if f.cfg.Once {
			return nil, io.EOF
		}
		if err := f.cfg.Sleep(ctx, f.cfg.Poll); err != nil {
			return nil, err
		}
	}
}

// PollConfig configures the polling of an endpoint agent's API.
type PollConfig struct {
	Source   string
	URL      string // https, or http to a loopback address only
	Token    string // sent as a bearer token; never journaled nor in errors
	Interval time.Duration
	Client   *http.Client
	Clock    monitor.Clock
	Sleep    Sleep
	// StateDir keeps the connector's checkpoint (B9, connector SDK): the
	// cursor and the recent identifiers survive a restart. Empty: a
	// temporary directory (no resumption after a restart).
	StateDir string
}

// pollDescriptor declares the EDR API connector to the SDK.
var pollDescriptor = connsdk.Descriptor{Name: "edr-api", APIVersion: "ghost.edr.v1",
	Permissions: []string{"lecture des évènements (jeton dédié, sans droit d'action)"},
	Contract:    connsdk.Contract{IDField: "id"}}

// MaxPollBody bounds one API answer.
const MaxPollBody = 8 << 20

// Poll fetches events from an endpoint agent's API: GET URL?cursor=C
// answering {"events": [...], "cursor": "..."} in the neutral EDR format.
type Poll struct {
	cfg     PollConfig
	run     *connsdk.Runner
	pending [][]byte // events of the last page beyond one batch
	c       counters
	errs    atomic.Uint64
}

// NewPoll checks the configuration.
func NewPoll(cfg PollConfig) (*Poll, error) {
	u, err := url.Parse(cfg.URL)
	if err != nil || u.Host == "" || u.User != nil {
		return nil, errors.New("connect: invalid API URL")
	}
	switch u.Scheme {
	case "https":
	case "http":
		ip := net.ParseIP(u.Hostname())
		if ip == nil || !ip.IsLoopback() {
			return nil, errors.New("connect: the API must be reached over https (http only to a loopback address)")
		}
	default:
		return nil, errors.New("connect: the API must be reached over https")
	}
	if cfg.Token == "" || cfg.Clock == nil {
		return nil, errors.New("connect: the API connector needs a token and a clock")
	}
	if cfg.Interval == 0 {
		cfg.Interval = 30 * time.Second
	}
	if cfg.Client == nil {
		// No redirect followed: the API answers at its URL, or not at all
		// (a redirect would lead the poll, and its token's host, elsewhere).
		cfg.Client = &http.Client{
			Timeout: 30 * time.Second,
			Transport: &http.Transport{
				Proxy:                  http.ProxyFromEnvironment,
				TLSClientConfig:        pqtls.Prefer(&tls.Config{MinVersion: tls.VersionTLS12}),
				MaxResponseHeaderBytes: 64 << 10,
			},
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		}
	}
	if cfg.Sleep == nil {
		cfg.Sleep = realSleep
	}
	return &Poll{cfg: cfg}, nil
}

func (p *Poll) ID() string { return p.cfg.Source }

// Stats returns the counters; Errors counts failed polls.
func (p *Poll) Stats() Stats { return p.c.snapshot() }

// Errors is the number of failed polls.
func (p *Poll) Errors() uint64 { return p.errs.Load() }

// ErrPoll reports a failed poll (the token is never part of it).
var ErrPoll = errors.New("connect: API poll failed")

// Next polls until the API returns events, through the connector SDK:
// checkpoint, rate limit, backoff, duplicates, health. A failed poll is
// counted and retried: an API outage does not stop monitoring. The
// previous batch is confirmed (checkpoint saved) when the collector asks
// for the next one, which means it handled it.
func (p *Poll) Next(ctx context.Context) ([][]byte, error) {
	if len(p.pending) > 0 {
		return p.take(), nil
	}
	if p.run == nil {
		if err := p.open(); err != nil {
			return nil, err
		}
	}
	if err := p.run.Commit(); err != nil {
		return nil, err
	}
	recs, err := p.run.Next(ctx)
	if err != nil {
		return nil, err
	}
	now := p.cfg.Clock.Now().UTC()
	out := make([][]byte, 0, len(recs))
	for _, raw := range recs {
		p.c.received.Add(1)
		rec, ok := adaptEDR(clip(raw), Context{Now: now})
		if !ok {
			p.c.unread.Add(1)
			rec = Convert(func([]byte, Context) ([]byte, bool) { return nil, false }, raw, Context{})
		}
		out = append(out, rec)
	}
	// The collector takes at most MaxBatch per batch: the rest waits for
	// the next call.
	p.pending = out
	return p.take(), nil
}

// Health is the connector's state (A4).
func (p *Poll) Health() connsdk.Health {
	if p.run == nil {
		return connsdk.Health{Connector: pollDescriptor.Name, State: connsdk.Healthy}
	}
	return p.run.Health()
}

func (p *Poll) open() error {
	dir := p.cfg.StateDir
	if dir == "" {
		d, err := os.MkdirTemp("", "ghost-poll-")
		if err != nil {
			return err
		}
		dir = d
	}
	d := pollDescriptor
	if p.cfg.Source != "" && connsdkName.MatchString(p.cfg.Source) {
		d.Name = p.cfg.Source
	}
	r, err := connsdk.New(d, connsdk.FetchFunc(p.fetch), connsdk.Config{StateDir: dir, Rate: 10, Idle: p.cfg.Interval,
		Now: p.cfg.Clock.Now, Sleep: func(ctx context.Context, d time.Duration) error { return p.cfg.Sleep(ctx, d) }})
	if err != nil {
		return err
	}
	p.run = r
	return nil
}

var connsdkName = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{1,63}$`)

func (p *Poll) fetch(ctx context.Context, cursor string) (connsdk.Page, error) {
	pg, err := p.poll(ctx, cursor)
	if err != nil && ctx.Err() == nil {
		p.errs.Add(1)
	}
	return pg, err
}

func (p *Poll) poll(ctx context.Context, cursor string) (connsdk.Page, error) {
	u, _ := url.Parse(p.cfg.URL)
	q := u.Query()
	if cursor != "" {
		q.Set("cursor", cursor)
	}
	u.RawQuery = q.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return connsdk.Page{}, ErrPoll
	}
	req.Header.Set("Authorization", "Bearer "+p.cfg.Token)
	req.Header.Set("Accept", "application/json")
	resp, err := p.cfg.Client.Do(req)
	if err != nil {
		return connsdk.Page{}, ErrPoll
	}
	defer func() { _ = resp.Body.Close() }()
	switch {
	case resp.StatusCode == http.StatusTooManyRequests:
		ra, _ := strconv.Atoi(resp.Header.Get("Retry-After"))
		return connsdk.Page{}, &connsdk.QuotaError{RetryAfter: time.Duration(ra) * time.Second}
	case resp.StatusCode != http.StatusOK:
		return connsdk.Page{}, fmt.Errorf("%w: status %d", ErrPoll, resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, MaxPollBody+1))
	if err != nil || len(body) > MaxPollBody {
		return connsdk.Page{}, fmt.Errorf("%w: answer unreadable or too large", ErrPoll)
	}
	var page struct {
		Events []json.RawMessage `json:"events"`
		Cursor string            `json:"cursor"`
	}
	if err := json.Unmarshal(body, &page); err != nil || len(page.Events) > 10*MaxBatch || len(page.Cursor) > 1024 {
		return connsdk.Page{}, fmt.Errorf("%w: unexpected answer", ErrPoll)
	}
	return connsdk.Page{Records: page.Events, Next: page.Cursor}, nil
}

func (p *Poll) take() [][]byte {
	n := min(len(p.pending), MaxBatch)
	batch := p.pending[:n:n]
	p.pending = p.pending[n:]
	return batch
}
