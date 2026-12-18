// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package apicu

import (
	"regexp"
	"strings"
)

// EgressConfig is layer 7's policy for data leaving through responses.
type EgressConfig struct {
	// AllowCardsOn lists paths that legitimately show card numbers (rare:
	// a payment page shows a masked number, never the full one).
	AllowCardsOn []string `json:"allow_cards_on"`
	// ErrorLeaks blocks responses that expose internal errors (stack
	// traces, SQL errors): they guide an attacker.
	ErrorLeaks bool `json:"error_leaks"`
	// DirectoryListing blocks automatic directory listings.
	DirectoryListing bool `json:"directory_listing"`
}

// Egress is layer 7 (the response side; the host egress firewall is in
// nftables.go and applies to the server's own outbound connections).
type Egress struct{ C EgressConfig }

func (*Egress) Level() int                   { return 7 }
func (*Egress) Name() string                 { return "sorties" }
func (*Egress) Inspect(x *Exchange) Decision { return Ok() }

var (
	cardRe       = regexp.MustCompile(`\b(?:\d[ -]?){13,19}\b`)
	privateKeyRe = regexp.MustCompile(`-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----`)
	cloudKeyRe   = regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`)
	errorLeaks   = []string{
		"Traceback (most recent call last)", "You have an error in your SQL syntax", "SQLSTATE[", "ORA-0", "PG::SyntaxError",
		"java.lang.NullPointerException", "at java.base/", "Fatal error: Uncaught", "Warning: mysqli", "System.Data.SqlClient.SqlException",
		"Microsoft OLE DB Provider", "Stack trace:", "django.db.utils.", "ActiveRecord::StatementInvalid",
	}
)

// luhn checks a card number candidate (digits only).
func luhn(d string) bool {
	sum, alt := 0, false
	for i := len(d) - 1; i >= 0; i-- {
		n := int(d[i] - '0')
		if alt {
			n *= 2
			if n > 9 {
				n -= 9
			}
		}
		sum += n
		alt = !alt
	}
	return sum%10 == 0
}

func hasCard(body string) bool {
	for _, m := range cardRe.FindAllString(body, 50) {
		d := strings.NewReplacer(" ", "", "-", "").Replace(m)
		if len(d) < 13 || len(d) > 19 || strings.Trim(d, string(d[0])) == "" { // all same digit
			continue
		}
		// Issuer prefixes of the main card networks reduce false positives
		// (order numbers, timestamps).
		if !(d[0] == '4' || (d[0] == '5' && d[1] >= '1' && d[1] <= '5') || (d[0] == '2' && d[1] >= '2' && d[1] <= '7') ||
			strings.HasPrefix(d, "34") || strings.HasPrefix(d, "37") || strings.HasPrefix(d, "6011") || strings.HasPrefix(d, "65")) {
			continue
		}
		if luhn(d) {
			return true
		}
	}
	return false
}

func (e *Egress) InspectResponse(x *Exchange) Decision {
	if len(x.RespBody) == 0 {
		return Ok()
	}
	b := string(x.RespBody)
	if privateKeyRe.MatchString(b) {
		return Deny("EGRESS-PRIVATE-KEY", "a private key was about to leave in a response")
	}
	if cloudKeyRe.MatchString(b) {
		return Deny("EGRESS-CLOUD-KEY", "a cloud access key was about to leave in a response")
	}
	allowed := false
	for _, p := range e.C.AllowCardsOn {
		if strings.HasPrefix(x.Req.URL.Path, p) {
			allowed = true
		}
	}
	if !allowed && hasCard(b) {
		return Deny("EGRESS-CARD", "a full payment card number was about to leave in a response")
	}
	if e.C.ErrorLeaks && x.RespStatus >= 500 || e.C.ErrorLeaks && x.RespStatus == 200 {
		for _, s := range errorLeaks {
			if strings.Contains(b, s) {
				return Deny("EGRESS-ERROR-LEAK", "an internal error message was about to leave: "+s)
			}
		}
	}
	if e.C.DirectoryListing && listing(b) {
		return Deny("EGRESS-DIR-LISTING", "automatic directory listing")
	}
	return Ok()
}

// listing recognises automatic directory listings of the common servers
// (Apache, Nginx, IIS, Python, Node, Tomcat, Lighttpd).
func listing(b string) bool {
	head := b
	if len(head) > 4096 {
		head = head[:4096]
	}
	for _, m := range []string{"<title>Index of /", "<h1>Index of /", "<title>Directory listing for /", "<h1>Directory listing for /",
		" - /</title>", "<title>Directory Listing For /", "<title>listing directory /"} {
		if strings.Contains(head, m) {
			return true
		}
	}
	return false
}
