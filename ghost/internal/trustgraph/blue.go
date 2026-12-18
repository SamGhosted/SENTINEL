// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package trustgraph

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"time"
)

// BlueRecords turns breaks that appeared (Diff) into records of the GHOST
// normalized event format, for a Blue source: the builtin rule
// "trust.chain-break" raises an alert for each. The deployment is the
// host; the code, node and severity travel as attributes (B39).
func BlueRecords(appeared []Break, now time.Time) [][]byte {
	var out [][]byte
	for _, b := range appeared {
		rec := map[string]any{
			"id": "tg-" + shortKey(b.Key()), "time": now.UTC().Format(time.RFC3339),
			"kind": "config", "action": "trustgraph.break", "outcome": "unknown",
			"host":    hostOf(b.Deployment),
			"message": b.Detail,
			"attrs":   map[string]string{"deployment": b.Deployment, "code": b.Code, "node": b.Node, "severity": b.Severity},
		}
		raw, _ := json.Marshal(rec)
		out = append(out, raw)
	}
	return out
}

func shortKey(k string) string {
	s := sha256.Sum256([]byte(k))
	return hex.EncodeToString(s[:12])
}

// hostOf maps a deployment identifier to a host name the Blue format
// accepts (letters, digits, dots and hyphens); the exact identifier is kept
// in the "deployment" attribute.
func hostOf(dep string) string {
	b := []byte(strings.ToLower(dep))
	for i, c := range b {
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '.' || c == '-') {
			b[i] = '-'
		}
	}
	return strings.Trim(string(b), "-.")
}
