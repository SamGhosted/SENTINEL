// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package oob

import "strings"

// extractToken returns the correlation token carried by a witness name under
// the collector's instance domain, and whether one was found. A witness name
// is "<token>.<domain>"; a target may prepend extra labels
// ("x.<token>.<domain>"), so the token is the label adjacent to the domain.
// Matching is case-insensitive; the result is validated by shape.
func extractToken(name, domain string) (string, bool) {
	name = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(name), "."))
	domain = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(domain), "."))
	if domain == "" || name == domain {
		return "", false
	}
	suffix := "." + domain
	if !strings.HasSuffix(name, suffix) {
		return "", false
	}
	remainder := strings.TrimSuffix(name, suffix)
	if remainder == "" {
		return "", false
	}
	labels := strings.Split(remainder, ".")
	tok := labels[len(labels)-1] // the label adjacent to the domain
	if !looksLikeToken(tok) {
		return "", false
	}
	return tok, true
}

// hostOnly strips a trailing ":port" from an HTTP Host header, leaving the
// hostname. It leaves a bracketed IPv6 literal (never a witness name) alone.
func hostOnly(host string) string {
	host = strings.TrimSpace(host)
	if strings.HasPrefix(host, "[") {
		return host
	}
	if i := strings.LastIndex(host, ":"); i >= 0 {
		return host[:i]
	}
	return host
}
