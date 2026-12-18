// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package netmap

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/engines/discovery"
	"github.com/SamGhosted/SENTINEL/ghost/internal/engines/fingerprint"
	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
	"github.com/SamGhosted/SENTINEL/ghost/internal/orchestrator"
)

const (
	// Name is the driver name, as written in findings.
	Name    = "netmap"
	Version = "0.1.0"
	// Technique is the technique name written in findings.
	Technique = "network-map"

	DefaultRate       = 10
	hardMaxRate       = 20
	DefaultMaxHosts   = 256
	hardMaxHosts      = 1024
	maxPorts          = 100
	maxHostBitsHard   = 10
	statusExecuted    = "executed"
	maxReasonsShown   = 3
	maxDecodeEvidence = 32 << 20
)

// DefaultPorts is the bounded list of usual service ports the map looks at
// (TCP only): remote access, mail, web, file sharing, printing, databases.
var DefaultPorts = []int{21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445, 515, 587, 631, 993, 1433, 3306, 3389, 5432, 5900, 6379, 8080, 8443, 9100, 27017}

// Outcome is what the guarded path answered for one request.
type Outcome struct {
	// Status is "executed", "denied" or "awaiting_approval".
	Status  string
	Reasons []string
	// Evidence is the engine's report (only when executed).
	Evidence []byte
}

// SubmitFunc submits a request through the guarded path (the application's
// Submit, or the operator socket) and returns its outcome. The driver has no
// other way to act.
type SubmitFunc func(ctx context.Context, req model.ActionRequest) (Outcome, error)

// Planner is the part of an engine the driver uses: Plan executes nothing.
type Planner interface {
	Plan(ctx context.Context, obj orchestrator.Objective) ([]model.ActionRequest, error)
}

// Driver maps a network through the guarded path.
type Driver struct {
	Submit      SubmitFunc
	Discovery   Planner
	Fingerprint Planner
	Clock       func() time.Time
}

// Params is the single objective of a run.
type Params struct {
	MandateID   string
	RequestedBy string
	// Range is a CIDR prefix (or one address) covered by the mandate.
	Range string
	// Ports are the TCP ports looked at (default DefaultPorts, at most 32).
	Ports []int
	// HTTPPorts are ports to read as HTTP when found open (besides the usual
	// 80 and 8080).
	HTTPPorts []int
	// Rate is the connections per second asked for (default 10, at most 20).
	Rate int
	// MaxHosts bounds the range size (default 256, at most 1024).
	MaxHosts int
	// RunID makes request identifiers unique per run.
	RunID string
}

type plan struct {
	prefix   netip.Prefix
	ports    []int
	httpOnly map[int]bool
	rate     int
}

func (p Params) validate() (plan, error) {
	if p.MandateID == "" || p.RequestedBy == "" {
		return plan{}, errors.New("netmap: mandate and requester are required")
	}
	r := strings.TrimSpace(p.Range)
	if r == "" {
		return plan{}, errors.New("netmap: no range")
	}
	var pre netip.Prefix
	if parsed, err := netip.ParsePrefix(r); err == nil {
		pre = parsed
	} else if a, err2 := netip.ParseAddr(r); err2 == nil {
		if a.Zone() != "" {
			return plan{}, errors.New("netmap: scoped ranges are refused")
		}
		pre = netip.PrefixFrom(a.Unmap(), a.Unmap().BitLen())
	} else {
		return plan{}, fmt.Errorf("netmap: %q is not an address range", clip(r))
	}
	if pre.Addr().Zone() != "" || pre.Addr().Is4In6() {
		return plan{}, errors.New("netmap: scoped or IPv4-mapped ranges are refused")
	}
	pre = pre.Masked()
	if pre.Addr().IsMulticast() || pre.Addr().IsUnspecified() {
		return plan{}, errors.New("netmap: multicast or unspecified ranges are refused")
	}
	maxHosts := p.MaxHosts
	if maxHosts <= 0 {
		maxHosts = DefaultMaxHosts
	}
	maxHosts = min(maxHosts, hardMaxHosts)
	hostBits := pre.Addr().BitLen() - pre.Bits()
	if hostBits > maxHostBitsHard || 1<<hostBits > maxHosts {
		return plan{}, fmt.Errorf("netmap: range %s is larger than %d addresses; split it", pre, maxHosts)
	}
	ports := p.Ports
	if len(ports) == 0 {
		ports = DefaultPorts
	}
	set := map[int]bool{}
	for _, x := range ports {
		if x < 1 || x > 65535 {
			return plan{}, fmt.Errorf("netmap: invalid port %d", x)
		}
		set[x] = true
	}
	if len(set) > maxPorts {
		return plan{}, fmt.Errorf("netmap: more than %d ports", maxPorts)
	}
	ports = ports[:0:0]
	for x := range set {
		ports = append(ports, x)
	}
	sort.Ints(ports)
	httpSet := map[int]bool{}
	for _, x := range p.HTTPPorts {
		if x < 1 || x > 65535 {
			return plan{}, fmt.Errorf("netmap: invalid HTTP port %d", x)
		}
		httpSet[x] = true
	}
	rate := p.Rate
	if rate <= 0 {
		rate = DefaultRate
	}
	return plan{prefix: pre, ports: ports, httpOnly: httpSet, rate: min(rate, hardMaxRate)}, nil
}

func clip(s string) string {
	if len(s) > 40 {
		return s[:40] + "…"
	}
	return s
}

func joinPorts(ps []int) string {
	s := make([]string, len(ps))
	for i, p := range ps {
		s[i] = strconv.Itoa(p)
	}
	return strings.Join(s, ",")
}

func strictDecode(data []byte, v any) error {
	if len(data) == 0 || len(data) > maxDecodeEvidence {
		return errors.New("evidence is empty or too large")
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	return dec.Decode(v)
}

// Map runs the whole chain: reconnaissance of the range, identification of
// every device that answered, then the merge. It returns the evidence (the
// encoded Map) and the Map. Any refusal or failure stops the run.
func (d *Driver) Map(ctx context.Context, p Params) ([]byte, Map, error) {
	if d.Submit == nil || d.Discovery == nil || d.Fingerprint == nil {
		return nil, Map{}, errors.New("netmap: driver is not wired to the guarded path")
	}
	pl, err := p.validate()
	if err != nil {
		return nil, Map{}, err
	}
	clock := d.Clock
	if clock == nil {
		clock = func() time.Time { return time.Now().UTC() }
	}
	run := func(planner Planner, tag, target string, params map[string]string) (Outcome, error) {
		params["run_id"] = p.RunID + tag
		reqs, err := planner.Plan(ctx, orchestrator.Objective{
			MandateID: p.MandateID, RequestedBy: p.RequestedBy, Targets: []string{target}, Params: params,
		})
		if err != nil {
			return Outcome{}, err
		}
		if len(reqs) != 1 {
			return Outcome{}, fmt.Errorf("netmap: %d requests planned, want 1", len(reqs))
		}
		out, err := d.Submit(ctx, reqs[0])
		if err != nil {
			return Outcome{}, fmt.Errorf("netmap: submit %s %s: %w", reqs[0].Engine, target, err)
		}
		if out.Status != statusExecuted {
			rs := out.Reasons
			if len(rs) > maxReasonsShown {
				rs = rs[:maxReasonsShown]
			}
			return Outcome{}, fmt.Errorf("netmap: %s on %s not executed (%s) %v: no map produced", reqs[0].Engine, target, out.Status, rs)
		}
		return out, nil
	}

	acc := newMerger()
	var st Stats
	target := pl.prefix.String()
	{
		out, err := run(d.Discovery, "-d", target, map[string]string{
			"ports": joinPorts(pl.ports), "rate_rps": strconv.Itoa(pl.rate),
		})
		if err != nil {
			return nil, Map{}, err
		}
		var rep discovery.Report
		if err := strictDecode(out.Evidence, &rep); err != nil || rep.Format != discovery.ReportFormat {
			return nil, Map{}, errors.New("netmap: discovery returned something that is not a discovery report")
		}
		if !rep.Complete {
			return nil, Map{}, fmt.Errorf("netmap: discovery of %s is incomplete (%d connection(s) not attempted): no map produced", target, rep.Stats.NotProbed)
		}
		acc.addDiscovery(rep, evSHA(out.Evidence), target)
		st.DiscoveryChunks++
	}
	for _, addr := range acc.liveAddresses() {
		ports, probes := acc.fingerprintPlan(addr, pl.httpOnly)
		if len(ports) == 0 {
			continue
		}
		params := map[string]string{"ports": joinPorts(ports), "rate_rps": strconv.Itoa(pl.rate)}
		if probes != "" {
			params[fingerprint.ParamProbes] = probes
		}
		params[fingerprint.ParamHosts] = addr
		out, err := run(d.Fingerprint, "-f-"+addr, target, params)
		if err != nil {
			return nil, Map{}, err
		}
		var rep fingerprint.Report
		if err := strictDecode(out.Evidence, &rep); err != nil || rep.Format != fingerprint.ReportFormat {
			return nil, Map{}, errors.New("netmap: fingerprint returned something that is not a fingerprint report")
		}
		if !rep.Complete {
			return nil, Map{}, fmt.Errorf("netmap: fingerprint of %s is incomplete: no map produced", addr)
		}
		acc.addFingerprint(rep, evSHA(out.Evidence), addr)
		st.Fingerprinted++
	}

	m := acc.build(clock().UTC(), pl, st)
	data, err := m.Marshal()
	if err != nil {
		return nil, Map{}, err
	}
	return data, m, nil
}

func evSHA(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}
