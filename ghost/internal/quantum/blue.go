// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package quantum

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"time"
)

// BlueRecords turns regressions into records of the GHOST normalized event
// format; the builtin rule "crypto.pq-regression" raises an alert for each.
func BlueRecords(rs []Regression, now time.Time) [][]byte {
	var out [][]byte
	for _, r := range rs {
		sum := sha256.Sum256([]byte(r.Asset + "|" + r.Detail))
		raw, _ := json.Marshal(map[string]any{
			"id": "pq-" + hex.EncodeToString(sum[:12]), "time": now.UTC().Format(time.RFC3339),
			"kind": "config", "action": "crypto.pq.regression", "outcome": "unknown",
			"host": hostOf(r.Asset), "message": r.Detail,
			"attrs": map[string]string{"asset": r.Asset},
		})
		out = append(out, raw)
	}
	return out
}

func hostOf(a string) string {
	b := []byte(strings.ToLower(a))
	for i, c := range b {
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '.' || c == '-') {
			b[i] = '-'
		}
	}
	return strings.Trim(string(b), "-.")
}
