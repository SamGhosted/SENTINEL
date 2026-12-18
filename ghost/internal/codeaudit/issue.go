// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package codeaudit

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
)

// Category groups the rules.
type Category string

const (
	CatInjection   Category = "injection"
	CatXSS         Category = "xss"
	CatDeserialize Category = "deserialization"
	CatPath        Category = "path"
	CatAccess      Category = "access-control"
	CatRedirect    Category = "open-redirect"
	CatSSRF        Category = "ssrf"
	CatCrypto      Category = "crypto"
	CatSecret      Category = "secret"
	CatDependency  Category = "dependency"
	CatPlatform    Category = "platform"
	CatImported    Category = "imported"
)

// Review statuses of an issue (set by the auditor).
const (
	StatusOpen          = "open"
	StatusConfirmed     = "confirmed"
	StatusFalsePositive = "false-positive"
	StatusAccepted      = "accepted-risk"
)

// Step is one point of an execution path (source to sink).
type Step struct {
	File string `json:"file"`
	Line int    `json:"line"`
	What string `json:"what"`
}

// Issue is one weakness found in the code.
type Issue struct {
	ID       string   `json:"id"`
	Rule     string   `json:"rule"`
	Category Category `json:"category"`
	CWE      string   `json:"cwe,omitempty"`
	Severity string   `json:"severity"` // critical, high, medium, low, info
	Title    string   `json:"title"`    // French
	File     string   `json:"file"`
	Line     int      `json:"line"`
	Snippet  string   `json:"snippet"` // secrets masked
	Path     []Step   `json:"path,omitempty"`
	Fix      string   `json:"fix"`
	Source   string   `json:"source"` // ghost, sarif:<tool>, history:<commit>
	Status   string   `json:"status"`
	Reviewer string   `json:"reviewer,omitempty"`
	Note     string   `json:"note,omitempty"`
}

// issueID is stable across runs: the rule, the file and the trimmed line
// text (not the line number, which moves when code is added above).
func issueID(rule, file, text string) string {
	h := sha256.Sum256([]byte(rule + "\x00" + file + "\x00" + strings.TrimSpace(text)))
	return hex.EncodeToString(h[:8])
}

// snippet returns the line (1-based) of src, clipped, secrets masked.
func snippet(src []byte, line int) string {
	n := 1
	start := 0
	for i, c := range src {
		if n == line {
			start = i
			break
		}
		if c == '\n' {
			n++
			start = i + 1
		}
	}
	end := start
	for end < len(src) && src[end] != '\n' {
		end++
	}
	s := strings.TrimSpace(string(src[start:end]))
	if len(s) > 200 {
		s = s[:200] + "…"
	}
	return maskSecrets(s)
}
