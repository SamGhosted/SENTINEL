// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package apicu

import (
	"sync"
	"time"
)

// counter counts events per key in a sliding window, bounded in memory.
type counter struct {
	mu  sync.Mutex
	m   map[string][]time.Time
	max int
}

func newCounter(max int) *counter { return &counter{m: map[string][]time.Time{}, max: max} }

func (c *counter) prune(k string, w time.Duration, now time.Time) []time.Time {
	ts := c.m[k]
	i := 0
	for i < len(ts) && now.Sub(ts[i]) > w {
		i++
	}
	return ts[i:]
}

// add records one event and returns the count in the window.
func (c *counter) add(k string, w time.Duration, now time.Time) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	ts := c.prune(k, w, now)
	if len(ts) == 0 && len(c.m) >= c.max {
		for key := range c.m {
			if len(c.prune(key, w, now)) == 0 {
				delete(c.m, key)
			}
		}
		if len(c.m) >= c.max {
			return 0
		}
	}
	if len(ts) < 10000 {
		ts = append(ts, now)
	}
	c.m[k] = ts
	return len(ts)
}

// over reports whether the window count reached limit.
func (c *counter) over(k string, limit int, w time.Duration, now time.Time) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.prune(k, w, now)) >= limit
}
