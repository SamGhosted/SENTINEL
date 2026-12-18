// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package codeaudit

import (
	"math"
	"regexp"
	"strings"
)

// secretRule finds a credential written in the code.
type secretRule struct {
	ID, Title string
	Re        *regexp.Regexp
	// Group is the submatch holding the value (0: the whole match).
	Group int
	// MinEntropy filters generic assignments (bits per character).
	MinEntropy float64
}

var secretRules = []secretRule{
	{ID: "SECRET-PRIVATE-KEY", Title: "Clé privée dans le code", Re: rx(`-----BEGIN ((RSA|EC|DSA|OPENSSH|ENCRYPTED|PGP) )?PRIVATE KEY( BLOCK)?-----`)},
	{ID: "SECRET-AWS", Title: "Clé d'accès AWS", Re: rx(`\b((AKIA|ASIA)[0-9A-Z]{16})\b`), Group: 1},
	{ID: "SECRET-GITHUB", Title: "Jeton GitHub", Re: rx(`\b(gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{60,255})\b`), Group: 1},
	{ID: "SECRET-GITLAB", Title: "Jeton GitLab", Re: rx(`\b(glpat-[A-Za-z0-9_-]{20,})\b`), Group: 1},
	{ID: "SECRET-SLACK", Title: "Jeton Slack", Re: rx(`\b(xox[abprs]-[A-Za-z0-9-]{10,})\b`), Group: 1},
	{ID: "SECRET-STRIPE", Title: "Clé secrète Stripe", Re: rx(`\b((sk|rk)_live_[A-Za-z0-9]{20,})\b`), Group: 1},
	{ID: "SECRET-GOOGLE", Title: "Clé d'API Google", Re: rx(`\b(AIza[0-9A-Za-z_-]{35})\b`), Group: 1},
	{ID: "SECRET-JWT", Title: "Jeton JWT dans le code", Re: rx(`\b(eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})\b`), Group: 1},
	{ID: "SECRET-URL-CRED", Title: "Identifiants dans une adresse de connexion", Re: rx(`\b[a-z][a-z0-9+.-]{1,20}://[^\s:/@"']{1,64}:([^\s@"'/]{4,128})@[^\s"']+`), Group: 1},
	{ID: "SECRET-ASSIGN", Title: "Mot de passe ou secret codé en dur",
		Re:    rx(`(?i)\b[\w.-]*(password|passwd|pwd|secret|api[_-]?key|apikey|access[_-]?key|auth[_-]?token|private[_-]?key|client[_-]?secret|jwt[_-]?secret)[\w.-]*["']?\s*(:=|=>|=|:)\s*["']([^"'\s]{6,200})["']`),
		Group: 3, MinEntropy: 2.5},
}

// placeholders are values that are not secrets.
var placeholder = rx(`(?i)^(\$\{.*\}|<.*>|\{\{.*\}\}|%\(.*\)s|x{4,}|\*{3,}|changeme|change_me|example|exemple|password|secret|your[_-].*|dummy|test|null|none|undefined|redacted|placeholder|todo|process\.env.*|os\.environ.*|env\(.*)$`)

// entropy is the Shannon entropy of s, in bits per character.
func entropy(s string) float64 {
	if s == "" {
		return 0
	}
	n := map[rune]float64{}
	for _, c := range s {
		n[c]++
	}
	var h float64
	l := float64(len([]rune(s)))
	for _, c := range n {
		p := c / l
		h -= p * math.Log2(p)
	}
	return h
}

// findSecrets reports the secrets of one text (a file or a history line).
func findSecrets(path string, data []byte, source string) []Issue {
	var out []Issue
	lines := strings.Split(string(data), "\n")
	for i, ln := range lines {
		if len(ln) > 4000 {
			continue
		}
		for _, r := range secretRules {
			m := r.Re.FindStringSubmatch(ln)
			if m == nil {
				continue
			}
			v := m[r.Group]
			if r.MinEntropy > 0 && (placeholder.MatchString(v) || entropy(v) < r.MinEntropy) {
				continue
			}
			out = append(out, Issue{ID: issueID(r.ID, path, ln), Rule: r.ID, Category: CatSecret, CWE: "CWE-798", Severity: secretSeverity(r.ID, path), Title: r.Title,
				File: path, Line: i + 1, Snippet: maskSecrets(strings.TrimSpace(clip(ln, 200))), Source: source,
				Fix: "Retirer le secret du code, le révoquer et en créer un nouveau, puis le lire depuis le coffre ou une variable d'environnement. Un secret présent dans l'historique Git reste lisible : il doit être révoqué."})
			break // one secret issue per line
		}
	}
	return out
}

// Secrets in test files and examples are graded down, not hidden.
func secretSeverity(rule, path string) string {
	p := strings.ToLower(path)
	if strings.Contains(p, "test") || strings.Contains(p, "example") || strings.Contains(p, "sample") || strings.HasSuffix(p, ".md") {
		return "low"
	}
	if rule == "SECRET-PRIVATE-KEY" || rule == "SECRET-AWS" || rule == "SECRET-STRIPE" {
		return "critical"
	}
	return "high"
}

func clip(s string, n int) string {
	if len(s) > n {
		return s[:n] + "…"
	}
	return s
}

// maskSecrets hides secret values in a text shown in a report: a value is
// replaced by its first two characters and "***".
func maskSecrets(s string) string {
	for _, r := range secretRules {
		s = r.Re.ReplaceAllStringFunc(s, func(m string) string {
			sm := r.Re.FindStringSubmatch(m)
			v := sm[r.Group]
			if r.ID == "SECRET-PRIVATE-KEY" || v == "" {
				return m
			}
			keep := 2
			if len(v) < 8 {
				keep = 0
			}
			return strings.Replace(m, v, v[:keep]+"***", 1)
		})
	}
	return s
}
