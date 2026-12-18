// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package netinv

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"time"
)

// MaxEvidence bounds an evidence document a findings adapter will read.
const MaxEvidence = 32 << 20

// Host is one address with the services an engine inventoried on it. Services
// are kept as raw JSON: the protocol-specific type is defined by each engine
// and decoded by its own findings adapter.
type Host struct {
	Address  string            `json:"address"`
	Services []json.RawMessage `json:"services,omitempty"`
}

// Stats summarizes one sweep.
type Stats struct {
	Addresses       int `json:"addresses"`
	PortsPerAddress int `json:"ports_per_address"`
	Attempts        int `json:"attempts"`
	Identified      int `json:"identified"`
	Closed          int `json:"closed"`
	NoResponse      int `json:"no_response"`
}

// Report is the evidence document every netinv engine produces.
type Report struct {
	Format      string `json:"format"`
	Version     string `json:"version"`
	GeneratedAt string `json:"generated_at"`
	Target      string `json:"target"`
	Rate        int    `json:"rate_rps"`
	Hosts       []Host `json:"hosts,omitempty"`
	Stats       Stats  `json:"stats"`
}

// DecodeReport strictly decodes evidence as a netinv report of the given
// format (unknown fields refused). A findings adapter uses it, then decodes
// each host's raw services into the engine's own service type.
func DecodeReport(evidence []byte, format, name string) (Report, error) {
	if len(evidence) == 0 || len(evidence) > MaxEvidence {
		return Report{}, fmt.Errorf("%s: evidence is empty or too large", name)
	}
	var rep Report
	dec := json.NewDecoder(bytes.NewReader(evidence))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&rep); err != nil {
		return Report{}, fmt.Errorf("%s: not a %s report: %w", name, format, err)
	}
	if rep.Format != format {
		return Report{}, fmt.Errorf("%s: not a %s report", name, format)
	}
	return rep, nil
}

// sweeper runs one execution: every port of every address, evenly paced, one
// connection at a time, halting on the first fatal error with no partial
// evidence (fail closed).
type sweeper struct {
	spec     Spec
	probe    Probe
	d        Dialer
	pace     func(context.Context) error
	budget   int
	now      func() time.Time
	deadline time.Time
	env      ProbeEnv
}

func (s *sweeper) run(ctx context.Context, addrs []netip.Addr, ports []int) ([]Host, Stats, error) {
	st := Stats{Addresses: len(addrs), PortsPerAddress: len(ports)}
	var hosts []Host
	for _, ip := range addrs {
		h := Host{Address: ip.String()}
		for _, port := range ports {
			if err := s.pace(ctx); err != nil {
				return nil, Stats{}, fmt.Errorf("%s: %w", s.spec.Name, err)
			}
			if s.budget < s.spec.ConnsPerProbe {
				return nil, Stats{}, fmt.Errorf("%s: connection budget exhausted", s.spec.Name)
			}
			s.budget -= s.spec.ConnsPerProbe
			if !s.deadline.IsZero() && !s.now().Before(s.deadline) {
				return nil, Stats{}, fmt.Errorf("%s: token deadline reached", s.spec.Name)
			}
			res, err := s.probe(ctx, s.d, ip.String(), port, s.env)
			if err != nil {
				return nil, Stats{}, err
			}
			st.Attempts++
			switch res.State {
			case Open:
				if res.Identified {
					st.Identified++
				}
				if res.Service != nil {
					raw, err := json.Marshal(res.Service)
					if err != nil {
						return nil, Stats{}, err
					}
					h.Services = append(h.Services, raw)
				}
			case Closed:
				st.Closed++
			default:
				st.NoResponse++
			}
		}
		if len(h.Services) > 0 {
			hosts = append(hosts, h)
		}
	}
	return hosts, st, nil
}

// Address formats an address:port pair for a dial.
func Address(host string, port int) string { return net.JoinHostPort(host, strconv.Itoa(port)) }
