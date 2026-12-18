// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package passive

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Errors never quote the input: the orchestrator journals the engine error
// (execution.failed), and a malformed line may carry a credential (a folded
// Authorization header, a cookie value). They give a line number only.

// splitLines bounds the work done on untrusted text.
func splitLines(data []byte) ([]string, error) {
	lines := strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n")
	if len(lines) > maxLines {
		return nil, fmt.Errorf("passive: more than %d lines", maxLines)
	}
	return lines, nil
}

// adder collects findings with bounded evidence.
type adder []Finding

func (a *adder) add(id, title, sev string, c Confidence, ev string) {
	*a = append(*a, Finding{ID: id, Title: title, Severity: sev, Confidence: c, Evidence: truncate(ev)})
}

// ---- DNS records ------------------------------------------------------------

// dnsClasses are the RFC 1035 classes that may precede the type.
var dnsClasses = map[string]bool{"IN": true, "CH": true, "HS": true, "CS": true}

func isDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

// parseRR reads a master-file line "name [TTL] [CLASS] TYPE value…" (TTL and
// class in either order, RFC 1035 §5.1). Relative names and "@" are not
// expanded: such records do not match the subject and are counted as other.
func parseRR(ln string) (name, typ, val string, ok bool) {
	f := strings.Fields(ln)
	if len(f) < 3 {
		return "", "", "", false
	}
	i := 1
	for n := 0; n < 2 && i < len(f) && (isDigits(f[i]) || dnsClasses[strings.ToUpper(f[i])]); n++ {
		i++
	}
	if i+1 >= len(f) {
		return "", "", "", false
	}
	name = strings.TrimSuffix(strings.ToLower(f[0]), ".")
	typ = strings.ToUpper(f[i])
	// Character-strings of one TXT record are concatenated without a space
	// (RFC 7208 §3.3).
	val = strings.Trim(strings.ReplaceAll(strings.Join(f[i+1:], " "), `" "`, ""), `"`)
	return name, typ, val, true
}

// analyseDNS reads zone-style records. Only records of the subject and of
// _dmarc.<subject> are analysed; the others are counted, not ignored
// silently. Absence of a record in a snapshot proves little, so absences are
// "probable", and only "theoretical" when the snapshot holds no record of the
// subject at all.
func analyseDNS(subject string, data []byte, _ time.Time) ([]Finding, map[string]string, error) {
	lines, err := splitLines(data)
	if err != nil {
		return nil, nil, err
	}
	var txt, dmarc, caa, ns []string
	other, mx, subjectRecords := 0, 0, 0
	for i, ln := range lines {
		ln = strings.TrimSpace(ln)
		if ln == "" || strings.HasPrefix(ln, "#") || strings.HasPrefix(ln, ";") {
			continue
		}
		name, typ, val, ok := parseRR(ln)
		if !ok {
			return nil, nil, fmt.Errorf("passive: unreadable DNS record on line %d", i+1)
		}
		if name == subject {
			subjectRecords++
		}
		switch {
		case name == subject && typ == "TXT":
			txt = append(txt, val)
		case name == "_dmarc."+subject && typ == "TXT":
			dmarc = append(dmarc, val)
		case name == subject && typ == "CAA":
			caa = append(caa, val)
		case name == subject && typ == "NS":
			ns = append(ns, val)
		case name == subject && typ == "MX":
			if f := strings.Fields(val); len(f) == 2 && f[0] == "0" && f[1] == "." {
				continue // null MX: the name accepts no mail (RFC 7505)
			}
			mx++
		default:
			other++
		}
	}

	var out adder
	absent := Probable
	if subjectRecords == 0 {
		absent = Theoretical
	}

	var spf []string
	for _, t := range txt {
		if f := strings.Fields(strings.ToLower(t)); len(f) > 0 && f[0] == "v=spf1" {
			spf = append(spf, t)
		}
	}
	switch {
	case len(spf) == 0:
		if mx > 0 {
			out.add("DNS-SPF-MISSING", "No SPF record while the name receives mail", "low", absent, "no TXT v=spf1 at "+subject)
		}
	case len(spf) > 1:
		out.add("DNS-SPF-MULTIPLE", "Several SPF records (permanent error under RFC 7208)", "medium", Confirmed, strings.Join(spf, " | "))
	default:
		switch spfAll(spf[0]) {
		case "+":
			out.add("DNS-SPF-PERMISSIVE", "SPF authorises every sender (+all)", "high", Confirmed, spf[0])
		case "?":
			out.add("DNS-SPF-NEUTRAL", "SPF ends with a neutral qualifier (?all)", "medium", Confirmed, spf[0])
		case "":
			out.add("DNS-SPF-NO-ALL", "SPF has no closing 'all' mechanism", "low", Confirmed, spf[0])
		}
	}

	var dm []string
	for _, t := range dmarc {
		first, _, _ := strings.Cut(t, ";")
		if strings.EqualFold(strings.ReplaceAll(first, " ", ""), "v=DMARC1") {
			dm = append(dm, t)
		}
	}
	switch {
	case len(dm) == 0:
		out.add("DNS-DMARC-MISSING", "No DMARC record", "low", absent, "no TXT v=DMARC1 at _dmarc."+subject)
	case len(dm) > 1:
		out.add("DNS-DMARC-MULTIPLE", "Several DMARC records: none applies (RFC 7489 §6.6.3)", "medium", Confirmed, strings.Join(dm, " | "))
	default:
		switch tagValue(dm[0], "p") {
		case "none":
			out.add("DNS-DMARC-MONITOR-ONLY", "DMARC policy is p=none (monitoring only)", "low", Confirmed, dm[0])
		case "quarantine", "reject":
		default:
			out.add("DNS-DMARC-INVALID", "DMARC record without a valid p= policy", "low", Confirmed, dm[0])
		}
	}

	if len(caa) == 0 {
		c := Probable
		if absent == Theoretical {
			c = Theoretical
		}
		out.add("DNS-CAA-MISSING", "No CAA record restricting certificate issuance", "info", c, "no CAA at "+subject)
	}
	if n := len(ns); n == 1 {
		out.add("DNS-NS-SINGLE", "Only one name server listed (RFC 2182 asks for at least two)", "medium", Probable, ns[0])
	}
	obs := map[string]string{
		"records_other_names": strconv.Itoa(other),
		"records_subject":     strconv.Itoa(subjectRecords),
		"mx_records":          strconv.Itoa(mx),
		"ns_records":          strconv.Itoa(len(ns)),
	}
	return out, obs, nil
}

// spfAll returns the qualifier of the first "all" mechanism of an SPF record
// ("+" when it has none, RFC 7208 §4.6.2), "-" for a redirect without "all",
// and "" when the record has neither.
func spfAll(rec string) string {
	for _, term := range strings.Fields(strings.ToLower(rec))[1:] {
		switch {
		case term == "all":
			return "+"
		case len(term) == 4 && strings.HasSuffix(term, "all") && strings.ContainsRune("+-~?", rune(term[0])):
			return term[:1]
		}
	}
	for _, term := range strings.Fields(strings.ToLower(rec)) {
		if strings.HasPrefix(term, "redirect=") {
			return "-"
		}
	}
	return ""
}

// tagValue reads one tag of a "k=v; k=v" record.
func tagValue(rec, tag string) string {
	for _, part := range strings.Split(rec, ";") {
		k, v, ok := strings.Cut(strings.TrimSpace(part), "=")
		if ok && strings.EqualFold(strings.TrimSpace(k), tag) {
			return strings.ToLower(strings.TrimSpace(v))
		}
	}
	return ""
}

// ---- HTTP headers -----------------------------------------------------------

var versionRe = regexp.MustCompile(`\d+\.\d+`)

// credentialHeaders are dropped on reading: the engine has no use for them
// and must never echo them. A response should not carry them; if the input
// does (a request pasted with the response), they are discarded unread.
var credentialHeaders = map[string]bool{
	"cookie": true, "authorization": true, "proxy-authorization": true,
	"x-api-key": true, "x-auth-token": true, "x-csrf-token": true, "x-xsrf-token": true,
	"x-amz-security-token": true,
}

// analyseHeaders reads "Name: value" lines of one response. Absence findings
// are "probable" (one response is a sample); weaknesses visible in a present
// header are "confirmed".
func analyseHeaders(_ string, data []byte, _ time.Time) ([]Finding, map[string]string, error) {
	lines, err := splitLines(data)
	if err != nil {
		return nil, nil, err
	}
	hdr := map[string]string{}
	var cookies []string
	status := 0
	for i, ln := range lines {
		if ln != "" && (ln[0] == ' ' || ln[0] == '\t') && strings.TrimSpace(ln) != "" {
			// A folded line continues the previous header, which may be a
			// credential: refused rather than guessed (RFC 9112 §5.2).
			return nil, nil, fmt.Errorf("passive: folded header on line %d is not supported", i+1)
		}
		ln = strings.TrimSpace(ln)
		if ln == "" {
			continue
		}
		if strings.HasPrefix(strings.ToUpper(ln), "HTTP/") {
			if status++; status > 1 {
				return nil, nil, errors.New("passive: several responses in the input; supply one at a time")
			}
			continue
		}
		k, v, ok := strings.Cut(ln, ":")
		if !ok {
			return nil, nil, fmt.Errorf("passive: unreadable header on line %d", i+1)
		}
		k, v = strings.ToLower(strings.TrimSpace(k)), strings.TrimSpace(v)
		switch {
		case credentialHeaders[k]:
		case k == "set-cookie":
			cookies = append(cookies, v)
		case hdr[k] != "":
			hdr[k] += ", " + v
		default:
			hdr[k] = v
		}
	}

	var out adder
	if v, ok := hdr["strict-transport-security"]; !ok {
		out.add("HDR-HSTS-MISSING", "No Strict-Transport-Security header", "medium", Probable, "absent from the supplied response")
	} else if age, err := strconv.ParseInt(tagValueSep(v, "max-age"), 10, 64); err != nil || age < 15552000 {
		out.add("HDR-HSTS-SHORT", "HSTS max-age below 180 days (or unreadable)", "low", Confirmed, "strict-transport-security: "+v)
	}
	csp, hasCSP := hdr["content-security-policy"]
	if !hasCSP {
		out.add("HDR-CSP-MISSING", "No Content-Security-Policy header", "low", Probable, "absent from the supplied response")
	} else if cspUnsafeScripts(csp) {
		out.add("HDR-CSP-UNSAFE", "CSP allows 'unsafe-inline' or 'unsafe-eval' scripts", "medium", Confirmed, "content-security-policy: "+csp)
	}
	if !strings.EqualFold(hdr["x-content-type-options"], "nosniff") {
		out.add("HDR-NOSNIFF-MISSING", "X-Content-Type-Options: nosniff not set", "low", Probable, "x-content-type-options: "+hdr["x-content-type-options"])
	}
	if _, xfo := hdr["x-frame-options"]; !xfo && cspDirective(csp, "frame-ancestors") == nil {
		out.add("HDR-FRAMING-OPEN", "Nothing prevents framing (no X-Frame-Options, no frame-ancestors)", "low", Probable, "absent from the supplied response")
	}
	if _, ok := hdr["referrer-policy"]; !ok {
		out.add("HDR-REFERRER-MISSING", "No Referrer-Policy header", "info", Theoretical, "absent from the supplied response")
	}
	if v := hdr["server"]; versionRe.MatchString(v) {
		out.add("HDR-SERVER-VERSION", "Server header discloses a version", "low", Confirmed, "server: "+v)
	}
	if v, ok := hdr["x-powered-by"]; ok {
		out.add("HDR-POWERED-BY", "X-Powered-By discloses the technology", "low", Confirmed, "x-powered-by: "+v)
	}
	for _, c := range cookies {
		name, attrs := parseSetCookie(c)
		ev := "cookie name: " + name // the value is a secret: never copied
		if name == "" {
			ev = "cookie without a name"
		}
		if !attrs["secure"] {
			out.add("HDR-COOKIE-NO-SECURE", "Cookie without the Secure attribute", "medium", Confirmed, ev)
		}
		if !attrs["httponly"] {
			out.add("HDR-COOKIE-NO-HTTPONLY", "Cookie without the HttpOnly attribute", "low", Confirmed, ev)
		}
	}
	obs := map[string]string{"headers": strconv.Itoa(len(hdr)), "set_cookie": strconv.Itoa(len(cookies))}
	return out, obs, nil
}

// parseSetCookie returns the cookie name and the set of attribute names
// (lower case) of a Set-Cookie value, following RFC 6265 §5.2: a pair
// without '=' has an empty name and is all value. The value is not returned.
func parseSetCookie(v string) (string, map[string]bool) {
	parts := strings.Split(v, ";")
	name, _, hasEq := strings.Cut(parts[0], "=")
	if !hasEq {
		name = ""
	}
	attrs := map[string]bool{}
	for _, p := range parts[1:] {
		k, _, _ := strings.Cut(p, "=")
		attrs[strings.ToLower(strings.TrimSpace(k))] = true
	}
	return strings.TrimSpace(name), attrs
}

// cspDirective returns the source list of the first directive called name,
// lower case, or nil when the policy has no such directive.
func cspDirective(csp, name string) []string {
	for _, d := range strings.FieldsFunc(strings.ToLower(csp), func(r rune) bool { return r == ';' || r == ',' }) {
		f := strings.Fields(d)
		if len(f) > 0 && f[0] == name {
			return append([]string{}, f[1:]...)
		}
	}
	return nil
}

// cspUnsafeScripts reports whether the directive that governs scripts
// (script-src, else default-src) allows eval, or inline code without a nonce
// or hash (which make browsers ignore 'unsafe-inline', CSP Level 2).
func cspUnsafeScripts(csp string) bool {
	src := cspDirective(csp, "script-src")
	if src == nil {
		src = cspDirective(csp, "default-src")
	}
	inline, guarded := false, false
	for _, s := range src {
		switch {
		case s == "'unsafe-eval'":
			return true
		case s == "'unsafe-inline'":
			inline = true
		case strings.HasPrefix(s, "'nonce-"), strings.HasPrefix(s, "'sha256-"), strings.HasPrefix(s, "'sha384-"), strings.HasPrefix(s, "'sha512-"):
			guarded = true
		}
	}
	return inline && !guarded
}

// tagValueSep reads one directive of a "k=v; k2=v2" or "k=v, k2" header.
func tagValueSep(rec, tag string) string {
	for _, part := range strings.FieldsFunc(rec, func(r rune) bool { return r == ';' || r == ',' }) {
		k, v, ok := strings.Cut(strings.TrimSpace(part), "=")
		if ok && strings.EqualFold(strings.TrimSpace(k), tag) {
			return strings.Trim(strings.TrimSpace(v), `"`)
		}
	}
	return ""
}

// ---- Certificate ------------------------------------------------------------

// analyseCert parses one public certificate (first PEM block, which must be a
// CERTIFICATE). An input that also holds a private key is refused: the
// engine handles public data only. The reference time is the request's, so
// the verdict does not depend on when the report is read.
func analyseCert(subject string, data []byte, ref time.Time) ([]Finding, map[string]string, error) {
	block, rest := pem.Decode(data)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, nil, errors.New("passive: no PEM certificate in the input")
	}
	for b, r := pem.Decode(rest); b != nil; b, r = pem.Decode(r) {
		if strings.Contains(b.Type, "PRIVATE KEY") {
			return nil, nil, errors.New("passive: the input holds a private key; supply the public certificate only")
		}
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, nil, fmt.Errorf("passive: unreadable certificate: %w", err)
	}
	var out adder
	na := cert.NotAfter.UTC().Format(time.RFC3339)
	switch {
	case ref.Before(cert.NotBefore):
		out.add("CERT-NOT-YET-VALID", "Certificate is not valid yet", "medium", Confirmed, "not_before "+cert.NotBefore.UTC().Format(time.RFC3339))
	case !ref.Before(cert.NotAfter):
		out.add("CERT-EXPIRED", "Certificate has expired", "high", Confirmed, "not_after "+na)
	case cert.NotAfter.Sub(ref) < 30*24*time.Hour:
		out.add("CERT-EXPIRES-SOON", "Certificate expires within 30 days", "medium", Confirmed, "not_after "+na)
	}
	if cert.VerifyHostname(subject) != nil {
		out.add("CERT-NAME-MISMATCH", "Certificate does not cover the subject name", "high", Confirmed, "dns names: "+strings.Join(cert.DNSNames, ","))
	}
	switch cert.SignatureAlgorithm {
	case x509.MD5WithRSA, x509.SHA1WithRSA, x509.ECDSAWithSHA1, x509.DSAWithSHA1:
		out.add("CERT-WEAK-SIGNATURE", "Certificate signed with a broken hash", "medium", Confirmed, cert.SignatureAlgorithm.String())
	}
	if k, ok := cert.PublicKey.(interface{ Size() int }); ok && cert.PublicKeyAlgorithm == x509.RSA && k.Size()*8 < 2048 {
		out.add("CERT-WEAK-KEY", "RSA key shorter than 2048 bits", "high", Confirmed, fmt.Sprintf("rsa %d bits", k.Size()*8))
	}
	if cert.NotAfter.Sub(cert.NotBefore) > 398*24*time.Hour {
		out.add("CERT-LONG-LIFETIME", "Validity above 398 days (public TLS limit)", "low", Confirmed, fmt.Sprintf("%d days", int(cert.NotAfter.Sub(cert.NotBefore).Hours()/24)))
	}
	if string(cert.RawIssuer) == string(cert.RawSubject) && cert.CheckSignature(cert.SignatureAlgorithm, cert.RawTBSCertificate, cert.Signature) == nil {
		out.add("CERT-SELF-SIGNED", "Certificate is self-signed", "medium", Confirmed, "issuer equals subject")
	}
	fp := sha256.Sum256(cert.Raw)
	obs := map[string]string{
		"sha256_fingerprint": hex.EncodeToString(fp[:]),
		"not_after":          na,
		"issuer_cn":          truncate(cert.Issuer.CommonName),
		"san_count":          strconv.Itoa(len(cert.DNSNames)),
	}
	return out, obs, nil
}
