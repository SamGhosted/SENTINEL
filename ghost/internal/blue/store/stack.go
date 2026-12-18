// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package store

import (
	"context"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/monitor"
)

// Stacking (palier D4): counting the values of a field over the events a
// query matches, to bring out the rare ones — the usual first move of a
// threat hunt (a process run on one host only, an account used from one
// unusual address).

// StackQuery is a query and the fields to count.
type StackQuery struct {
	Query
	// Fields to count: host, user, src_ip, dst_ip, dst_port, process,
	// action, kind, outcome, source, or "attr:NAME" for an attribute.
	Fields []string `json:"fields"`
	// Top is how many values each list keeps (default 20, at most 1000).
	Top int `json:"top,omitempty"`
}

// ValueCount is one value of a stacked field.
type ValueCount struct {
	Value string    `json:"value"`
	Count int       `json:"count"`
	First time.Time `json:"first"` // reception time of its first event
	Last  time.Time `json:"last"`
}

// Stack is the count of one field.
type Stack struct {
	Field    string       `json:"field"`
	Distinct int          `json:"distinct"` // values counted
	Missing  int          `json:"missing"`  // matched events without the field
	Overflow bool         `json:"overflow"` // more distinct values than counted (count or memory bound): "rarest" may miss some
	Rarest   []ValueCount `json:"rarest"`   // least frequent first
	Common   []ValueCount `json:"common"`   // most frequent first
}

// StackResult is the answer to a StackQuery.
type StackResult struct {
	Matched int     `json:"matched"`
	Stacks  []Stack `json:"stacks"`
	walkStats
}

// Stacking bounds.
const (
	DefaultTop        = 20
	MaxTop            = 1000
	MaxStackFields    = 8
	MaxDistinctValues = 100_000 // per field
)

var attrNameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)

// maxStackBytes bounds the memory of one stacking, every field together
// (values are hostile input: up to 8 fields of 100 000 values of up to
// 4 KiB). A value costs its length plus stackValueOverhead. A variable for
// the tests.
var maxStackBytes = 256 << 20

const stackValueOverhead = 96

// StackField reads a stackable field of an event ("" and false when the
// event does not carry it). It is exported for the hunts.
func StackField(e monitor.Event, f string) (string, bool) {
	switch f {
	case "host":
		return e.Host, e.Host != ""
	case "user":
		return strings.ToLower(e.User), e.User != ""
	case "src_ip":
		return e.SrcIP.String(), e.SrcIP.IsValid()
	case "dst_ip":
		return e.DstIP.String(), e.DstIP.IsValid()
	case "dst_port":
		return strconv.Itoa(int(e.DstPort)), e.DstPort != 0
	case "process":
		return e.Process, e.Process != ""
	case "action":
		return e.Action, e.Action != ""
	case "kind":
		return string(e.Kind), e.Kind != ""
	case "outcome":
		return string(e.Outcome), e.Outcome != ""
	case "source":
		return e.Source, e.Source != ""
	}
	if name, ok := strings.CutPrefix(f, "attr:"); ok {
		v, ok := e.Attrs[name]
		return v, ok
	}
	return "", false
}

// ValidStackField reports whether f can be stacked.
func ValidStackField(f string) bool {
	switch f {
	case "host", "user", "src_ip", "dst_ip", "dst_port", "process", "action", "kind", "outcome", "source":
		return true
	}
	name, ok := strings.CutPrefix(f, "attr:")
	return ok && attrNameRE.MatchString(name)
}

type tally struct {
	n           int
	first, last time.Time
}

// Stack counts the fields over every event q matches (q.Limit and
// q.Newest do not apply), within the scan budget.
func (s *Store) Stack(ctx context.Context, sq StackQuery) (StackResult, error) {
	if len(sq.Fields) == 0 || len(sq.Fields) > MaxStackFields {
		return StackResult{}, fmt.Errorf("%w: 1 to %d fields to count", ErrQuery, MaxStackFields)
	}
	seen := map[string]bool{}
	for _, f := range sq.Fields {
		if !ValidStackField(f) || seen[f] {
			return StackResult{}, fmt.Errorf("%w: field %q cannot be counted (or is repeated)", ErrQuery, f)
		}
		seen[f] = true
	}
	if sq.Top == 0 {
		sq.Top = DefaultTop
	}
	if sq.Top < 0 || sq.Top > MaxTop {
		return StackResult{}, fmt.Errorf("%w: top must be between 1 and %d", ErrQuery, MaxTop)
	}
	q := sq.Query
	q.Newest, q.Limit = false, 1 // the limit does not apply; 1 passes compile
	counts := make([]map[string]*tally, len(sq.Fields))
	missing := make([]int, len(sq.Fields))
	overflow := make([]bool, len(sq.Fields))
	for i := range counts {
		counts[i] = map[string]*tally{}
	}
	var res StackResult
	budget := maxStackBytes
	_, err := s.walk(ctx, q, &res.walkStats, func(e monitor.Event) bool {
		res.Matched++
		for i, f := range sq.Fields {
			v, ok := StackField(e, f)
			if !ok {
				missing[i]++
				continue
			}
			t, ok := counts[i][v]
			if !ok {
				if len(counts[i]) >= MaxDistinctValues || budget < len(v)+stackValueOverhead {
					overflow[i] = true
					continue
				}
				budget -= len(v) + stackValueOverhead
				t = &tally{first: e.Received}
				counts[i][v] = t
			}
			t.n++
			t.last = e.Received
		}
		return true
	})
	if err != nil {
		return StackResult{}, err
	}
	for i, f := range sq.Fields {
		all := make([]ValueCount, 0, len(counts[i]))
		for v, t := range counts[i] {
			all = append(all, ValueCount{Value: v, Count: t.n, First: t.first, Last: t.last})
		}
		sort.Slice(all, func(a, b int) bool {
			if all[a].Count != all[b].Count {
				return all[a].Count < all[b].Count
			}
			return all[a].Value < all[b].Value
		})
		st := Stack{Field: f, Distinct: len(all), Missing: missing[i], Overflow: overflow[i]}
		n := min(sq.Top, len(all))
		st.Rarest = append([]ValueCount{}, all[:n]...)
		st.Common = make([]ValueCount, 0, n)
		for k := len(all) - 1; k >= len(all)-n; k-- {
			st.Common = append(st.Common, all[k])
		}
		res.Stacks = append(res.Stacks, st)
	}
	return res, nil
}
