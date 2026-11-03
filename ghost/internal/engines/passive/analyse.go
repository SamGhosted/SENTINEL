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

// splitLines bounds the work done on untrusted text.
func splitLines(data []byte) ([]string, error) {
	lines := strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n")
	if len(lines) > maxLines {
		return nil, fmt.Errorf("passive: more than %d lines", maxLines)
	}
	return lines, nil
}

// ---- DNS records ------------------------------------------------------------

// analyseDNS reads zone-style lines "name TYPE value…". Only records of the
// subject and of _dmarc.<subject> are analysed; the others are counted, not
// ignored silently. Absence of a record in a snapshot proves little, so
// absences are "probable".
func analyseDNS(subject string, data []byte, _ time.Time) ([]Finding, map[string]string, error) {
	lines, err := splitLines(data)
	if err != nil {
		return nil, nil, err
	}
	var txt, dmarc, caa, ns []string
	other, mx := 0, 0
	for _, ln := range lines {
		ln = strings.TrimSpace(ln)
		if ln == "" || strings.HasPrefix(ln, "#") || strings.HasPrefix(ln, ";") {
			continue
		}
		f := strings.Fields(ln)
		if len(f) < 3 {
			return nil, nil, fmt.Errorf("passive: unreadable DNS record %q", truncate(ln))
		}
		name, typ, val := strings.TrimSuffix(strings.ToLower(f[0]), "."), strings.ToUpper(f[1]), strings.Join(f[2:], " ")
		val = strings.Trim(strings.ReplaceAll(val, `" "`, ""), `"`)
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
			mx++
		default:
			other++
		}
	}

	var out []Finding
	add := func(id, title, sev string, c Confidence, ev string) {
		out = append(out, Finding{ID: id, Title: title, Severity: sev, Confidence: c, Evidence: truncate(ev)})
	}

	var spf []string
	for _, t := range txt {
		if strings.HasPrefix(strings.ToLower(t), "v=spf1") {
			spf = append(spf, t)
		}
	}
	switch {
	case len(spf) == 0:
		if mx > 0 {
			add("DNS-SPF-MISSING", "No SPF record while the name receives mail", "low", Probable, "no TXT v=spf1 at "+subject)
		}
	case len(spf) > 1:
		add("DNS-SPF-MULTIPLE", "Several SPF records (permanent error under RFC 7208)", "medium", Confirmed, strings.Join(spf, " | "))
	default:
		low := " " + strings.ToLower(spf[0]) + " "
		switch {
		case strings.Contains(low, " +all "):
			add("DNS-SPF-PERMISSIVE", "SPF authorises every sender (+all)", "high", Confirmed, spf[0])
		case strings.Contains(low, " ?all "):
			add("DNS-SPF-NEUTRAL", "SPF ends with a neutral qualifier (?all)", "medium", Confirmed, spf[0])
		case !strings.Contains(low, " -all ") && !strings.Contains(low, " ~all ") && !strings.Contains(low, " redirect="):
			add("DNS-SPF-NO-ALL", "SPF has no closing 'all' mechanism", "low", Confirmed, spf[0])
		}
	}

	var dm []string
	for _, t := range dmarc {
		if strings.HasPrefix(strings.ToLower(t), "v=dmarc1") {
			dm = append(dm, t)
		}
	}
	if len(dm) == 0 {
		add("DNS-DMARC-MISSING", "No DMARC record", "low", Probable, "no TXT v=DMARC1 at _dmarc."+subject)
	} else if p := tagValue(dm[0], "p"); p == "none" {
		add("DNS-DMARC-MONITOR-ONLY", "DMARC policy is p=none (monitoring only)", "low", Confirmed, dm[0])
	}

	if len(caa) == 0 {
		add("DNS-CAA-MISSING", "No CAA record restricting certificate issuance", "info", Probable, "no CAA at "+subject)
	}
	if n := len(ns); n == 1 {
		add("DNS-NS-SINGLE", "Only one name server listed (RFC 2182 asks for at least two)", "medium", Probable, ns[0])
	}
	obs := map[string]string{
		"records_other_names": strconv.Itoa(other),
		"mx_records":          strconv.Itoa(mx),
		"ns_records":          strconv.Itoa(len(ns)),
	}
	return out, obs, nil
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
// and must never echo them.
var credentialHeaders = map[string]bool{"cookie": true, "authorization": true, "proxy-authorization": true}

// analyseHeaders reads "Name: value" lines of one response. Absence findings
// are "probable" (one response is a sample); weaknesses visible in a present
// header are "confirmed".
func analyseHeaders(subject string, data []byte, _ time.Time) ([]Finding, map[string]string, error) {
	lines, err := splitLines(data)
	if err != nil {
		return nil, nil, err
	}
	hdr := map[string]string{}
	var cookies []string
	for _, ln := range lines {
		ln = strings.TrimSpace(ln)
		if ln == "" || strings.HasPrefix(strings.ToUpper(ln), "HTTP/") {
			continue
		}
		k, v, ok := strings.Cut(ln, ":")
		if !ok {
			return nil, nil, fmt.Errorf("passive: unreadable header line %q", truncate(ln))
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

	var out []Finding
	add := func(id, title, sev string, c Confidence, ev string) {
		out = append(out, Finding{ID: id, Title: title, Severity: sev, Confidence: c, Evidence: truncate(ev)})
	}

	if v, ok := hdr["strict-transport-security"]; !ok {
		add("HDR-HSTS-MISSING", "No Strict-Transport-Security header", "medium", Probable, "absent from the supplied response")
	} else if age, err := strconv.ParseInt(tagValueSep(v, "max-age"), 10, 64); err != nil || age < 15552000 {
		add("HDR-HSTS-SHORT", "HSTS max-age below 180 days (or unreadable)", "low", Confirmed, "strict-transport-security: "+v)
	}
	csp, hasCSP := hdr["content-security-policy"]
	if !hasCSP {
		add("HDR-CSP-MISSING", "No Content-Security-Policy header", "low", Probable, "absent from the supplied response")
	} else if strings.Contains(csp, "'unsafe-inline'") || strings.Contains(csp, "'unsafe-eval'") {
		add("HDR-CSP-UNSAFE", "CSP allows 'unsafe-inline' or 'unsafe-eval'", "medium", Confirmed, "content-security-policy: "+csp)
	}
	if !strings.EqualFold(hdr["x-content-type-options"], "nosniff") {
		add("HDR-NOSNIFF-MISSING", "X-Content-Type-Options: nosniff not set", "low", Probable, "x-content-type-options: "+hdr["x-content-type-options"])
	}
	if _, xfo := hdr["x-frame-options"]; !xfo && !strings.Contains(csp, "frame-ancestors") {
		add("HDR-FRAMING-OPEN", "Nothing prevents framing (no X-Frame-Options, no frame-ancestors)", "low", Probable, "absent from the supplied response")
	}
	if _, ok := hdr["referrer-policy"]; !ok {
		add("HDR-REFERRER-MISSING", "No Referrer-Policy header", "info", Theoretical, "absent from the supplied response")
	}
	if v := hdr["server"]; versionRe.MatchString(v) {
		add("HDR-SERVER-VERSION", "Server header discloses a version", "low", Confirmed, "server: "+v)
	}
	if v, ok := hdr["x-powered-by"]; ok {
		add("HDR-POWERED-BY", "X-Powered-By discloses the technology", "low", Confirmed, "x-powered-by: "+v)
	}
	for _, c := range cookies {
		attrs := strings.ToLower(c)
		name, _, _ := strings.Cut(c, "=")
		name = strings.TrimSpace(name) // the value is a secret: never copied
		if !strings.Contains(attrs, "; secure") {
			add("HDR-COOKIE-NO-SECURE", "Cookie without the Secure attribute", "medium", Confirmed, "cookie name: "+name)
		}
		if !strings.Contains(attrs, "; httponly") {
			add("HDR-COOKIE-NO-HTTPONLY", "Cookie without the HttpOnly attribute", "low", Confirmed, "cookie name: "+name)
		}
	}
	obs := map[string]string{"headers": strconv.Itoa(len(hdr)), "set_cookie": strconv.Itoa(len(cookies))}
	return out, obs, nil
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

// analyseCert parses one public certificate (first CERTIFICATE block). The
// reference time is the request's, so the verdict does not depend on when the
// report is read.
func analyseCert(subject string, data []byte, ref time.Time) ([]Finding, map[string]string, error) {
	block, _ := pem.Decode(data)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, nil, errors.New("passive: no PEM certificate in the input")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, nil, fmt.Errorf("passive: unreadable certificate: %w", err)
	}
	var out []Finding
	add := func(id, title, sev string, c Confidence, ev string) {
		out = append(out, Finding{ID: id, Title: title, Severity: sev, Confidence: c, Evidence: truncate(ev)})
	}
	na := cert.NotAfter.UTC().Format(time.RFC3339)
	switch {
	case ref.Before(cert.NotBefore):
		add("CERT-NOT-YET-VALID", "Certificate is not valid yet", "medium", Confirmed, "not_before "+cert.NotBefore.UTC().Format(time.RFC3339))
	case !ref.Before(cert.NotAfter):
		add("CERT-EXPIRED", "Certificate has expired", "high", Confirmed, "not_after "+na)
	case cert.NotAfter.Sub(ref) < 30*24*time.Hour:
		add("CERT-EXPIRES-SOON", "Certificate expires within 30 days", "medium", Confirmed, "not_after "+na)
	}
	if cert.VerifyHostname(subject) != nil {
		add("CERT-NAME-MISMATCH", "Certificate does not cover the subject name", "high", Confirmed, "dns names: "+strings.Join(cert.DNSNames, ","))
	}
	switch cert.SignatureAlgorithm {
	case x509.MD5WithRSA, x509.SHA1WithRSA, x509.ECDSAWithSHA1, x509.DSAWithSHA1:
		add("CERT-WEAK-SIGNATURE", "Certificate signed with a broken hash", "medium", Confirmed, cert.SignatureAlgorithm.String())
	}
	if k, ok := cert.PublicKey.(interface{ Size() int }); ok && cert.PublicKeyAlgorithm == x509.RSA && k.Size()*8 < 2048 {
		add("CERT-WEAK-KEY", "RSA key shorter than 2048 bits", "high", Confirmed, fmt.Sprintf("rsa %d bits", k.Size()*8))
	}
	if cert.NotAfter.Sub(cert.NotBefore) > 398*24*time.Hour {
		add("CERT-LONG-LIFETIME", "Validity above 398 days (public TLS limit)", "low", Confirmed, fmt.Sprintf("%d days", int(cert.NotAfter.Sub(cert.NotBefore).Hours()/24)))
	}
	if string(cert.RawIssuer) == string(cert.RawSubject) && cert.CheckSignature(cert.SignatureAlgorithm, cert.RawTBSCertificate, cert.Signature) == nil {
		add("CERT-SELF-SIGNED", "Certificate is self-signed", "medium", Confirmed, "issuer equals subject")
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
