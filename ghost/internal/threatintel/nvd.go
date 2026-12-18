// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package threatintel

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/vuln"
)

// CPEs maps the product names GHOST's inventory produces (vuln.Normalize of
// a banner or a package name) to the NVD CPE product identifiers that name
// the same software. A product absent from this table is reported as "not
// covered by NVD" rather than guessed.
var CPEs = map[string][]string{
	"nginx":         {"cpe:2.3:a:f5:nginx", "cpe:2.3:a:nginx:nginx"},
	"apache":        {"cpe:2.3:a:apache:http_server"},
	"httpd":         {"cpe:2.3:a:apache:http_server"},
	"openssh":       {"cpe:2.3:a:openbsd:openssh"},
	"openssl":       {"cpe:2.3:a:openssl:openssl"},
	"php":           {"cpe:2.3:a:php:php"},
	"microsoft-iis": {"cpe:2.3:a:microsoft:internet_information_services"},
	"lighttpd":      {"cpe:2.3:a:lighttpd:lighttpd"},
	"exim":          {"cpe:2.3:a:exim:exim"},
	"postfix":       {"cpe:2.3:a:postfix:postfix"},
	"proftpd":       {"cpe:2.3:a:proftpd:proftpd"},
	"vsftpd":        {"cpe:2.3:a:beasts:vsftpd"},
	"mysql":         {"cpe:2.3:a:oracle:mysql"},
	"mariadb":       {"cpe:2.3:a:mariadb:mariadb"},
	"postgresql":    {"cpe:2.3:a:postgresql:postgresql"},
	"redis":         {"cpe:2.3:a:redis:redis"},
	"dropbear":      {"cpe:2.3:a:dropbear_ssh_project:dropbear_ssh"},
	"wordpress":     {"cpe:2.3:a:wordpress:wordpress"},
	"tomcat":        {"cpe:2.3:a:apache:tomcat"},
	"jetty":         {"cpe:2.3:a:eclipse:jetty"},
	"samba":         {"cpe:2.3:a:samba:samba"},
	"bind":          {"cpe:2.3:a:isc:bind"},
	"dovecot":       {"cpe:2.3:a:dovecot:dovecot"},
	"haproxy":       {"cpe:2.3:a:haproxy:haproxy"},
	"squid":         {"cpe:2.3:a:squid-cache:squid"},
}

// Summary is what the pack keeps of an NVD record, for the reports: the
// score, its vector and the first English description, quoted as the
// source wrote it (it is data, never an instruction, and never rewritten).
type Summary struct {
	CVSS         float64 `json:"cvss"`
	Vector       string  `json:"vector,omitempty"`
	Description  string  `json:"description,omitempty"`
	Published    string  `json:"published,omitempty"`
	LastModified string  `json:"last_modified,omitempty"`
}

// NVD fetches the CVEs of products from the NVD API 2.0.
type NVD struct {
	Client *http.Client
	Base   string // default https://services.nvd.nist.gov/rest/json/cves/2.0
	APIKey string // optional: higher rate limit (50 requests / 30 s instead of 5)
	// Sleep waits between requests (rate limit); default time.Sleep with
	// 6.5 s without a key, 0.7 s with one.
	Sleep func(ctx context.Context, d time.Duration) error
	// MaxPerProduct bounds the CVEs kept per product (default 5000).
	MaxPerProduct int
}

type nvdPage struct {
	ResultsPerPage  int `json:"resultsPerPage"`
	StartIndex      int `json:"startIndex"`
	TotalResults    int `json:"totalResults"`
	Vulnerabilities []struct {
		CVE struct {
			ID           string `json:"id"`
			Published    string `json:"published"`
			LastModified string `json:"lastModified"`
			Descriptions []struct {
				Lang  string `json:"lang"`
				Value string `json:"value"`
			} `json:"descriptions"`
			Metrics map[string][]struct {
				CVSSData struct {
					BaseScore    float64 `json:"baseScore"`
					VectorString string  `json:"vectorString"`
				} `json:"cvssData"`
			} `json:"metrics"`
			Configurations []struct {
				Nodes []struct {
					CPEMatch []struct {
						Vulnerable            bool   `json:"vulnerable"`
						Criteria              string `json:"criteria"`
						VersionStartIncluding string `json:"versionStartIncluding"`
						VersionStartExcluding string `json:"versionStartExcluding"`
						VersionEndIncluding   string `json:"versionEndIncluding"`
						VersionEndExcluding   string `json:"versionEndExcluding"`
					} `json:"cpeMatch"`
				} `json:"nodes"`
			} `json:"configurations"`
		} `json:"cve"`
	} `json:"vulnerabilities"`
}

const maxNVDPage = 32 << 20

func realSleep(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// Fetch returns, for each product of the table, its CVEs as vuln entries
// (version ranges from the CPE configurations) and their summaries. A
// product without a CPE is listed in uncovered. A failed request fails the
// whole fetch: a partial pack would silently miss weaknesses.
func (n *NVD) Fetch(ctx context.Context, products []string) (entries []vuln.Entry, summaries map[string]Summary, uncovered []string, err error) {
	base := n.Base
	if base == "" {
		base = "https://services.nvd.nist.gov/rest/json/cves/2.0"
	}
	sleep := n.Sleep
	if sleep == nil {
		sleep = realSleep
	}
	gap := 6500 * time.Millisecond
	if n.APIKey != "" {
		gap = 700 * time.Millisecond
	}
	max := n.MaxPerProduct
	if max == 0 {
		max = 5000
	}
	summaries = map[string]Summary{}
	seenProduct := map[string]bool{}
	first := true
	sort.Strings(products)
	for _, product := range products {
		if seenProduct[product] {
			continue
		}
		seenProduct[product] = true
		cpes, ok := CPEs[product]
		if !ok {
			uncovered = append(uncovered, product)
			continue
		}
		kept := 0
		for _, cpe := range cpes {
			for start := 0; ; {
				if !first {
					if err := sleep(ctx, gap); err != nil {
						return nil, nil, nil, err
					}
				}
				first = false
				q := url.Values{"virtualMatchString": {cpe}, "resultsPerPage": {"2000"}, "startIndex": {strconv.Itoa(start)}}
				page, err := n.page(ctx, base+"?"+q.Encode())
				if err != nil {
					return nil, nil, nil, fmt.Errorf("nvd %s: %w", product, err)
				}
				for _, v := range page.Vulnerabilities {
					if kept >= max {
						break
					}
					e, s, ok := entryOf(product, cpe, v.CVE.ID, v.CVE.Configurations, v.CVE.Metrics, v.CVE.Descriptions, v.CVE.Published, v.CVE.LastModified)
					if !ok {
						continue
					}
					entries = append(entries, e)
					summaries[e.ID] = s
					kept++
				}
				start += len(page.Vulnerabilities)
				if len(page.Vulnerabilities) == 0 || start >= page.TotalResults || kept >= max {
					break
				}
			}
		}
	}
	return entries, summaries, uncovered, nil
}

func (n *NVD) page(ctx context.Context, u string) (nvdPage, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nvdPage{}, err
	}
	req.Header.Set("User-Agent", "ghost-threatintel/1")
	if n.APIKey != "" {
		req.Header.Set("apiKey", n.APIKey)
	}
	c := n.Client
	if c == nil {
		c = &http.Client{Timeout: 90 * time.Second}
	}
	resp, err := c.Do(req)
	if err != nil {
		return nvdPage{}, errors.New("request failed") // the URL never in the error
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nvdPage{}, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxNVDPage+1))
	if err != nil || len(b) > maxNVDPage {
		return nvdPage{}, errors.New("answer unreadable or too large")
	}
	var p nvdPage
	if err := json.Unmarshal(b, &p); err != nil {
		return nvdPage{}, errors.New("answer is not an NVD page")
	}
	return p, nil
}

func entryOf(product, cpe, id string, configs []struct {
	Nodes []struct {
		CPEMatch []struct {
			Vulnerable            bool   `json:"vulnerable"`
			Criteria              string `json:"criteria"`
			VersionStartIncluding string `json:"versionStartIncluding"`
			VersionStartExcluding string `json:"versionStartExcluding"`
			VersionEndIncluding   string `json:"versionEndIncluding"`
			VersionEndExcluding   string `json:"versionEndExcluding"`
		} `json:"cpeMatch"`
	} `json:"nodes"`
}, metrics map[string][]struct {
	CVSSData struct {
		BaseScore    float64 `json:"baseScore"`
		VectorString string  `json:"vectorString"`
	} `json:"cvssData"`
}, descs []struct {
	Lang  string `json:"lang"`
	Value string `json:"value"`
}, published, modified string) (vuln.Entry, Summary, bool) {
	e := vuln.Entry{ID: id, Product: product}
	prefix := cpe + ":"
	for _, c := range configs {
		for _, n := range c.Nodes {
			for _, m := range n.CPEMatch {
				if !m.Vulnerable || !strings.HasPrefix(m.Criteria, prefix) {
					continue
				}
				// cpe:2.3:a:vendor:product:VERSION:...
				parts := strings.Split(m.Criteria, ":")
				ver := ""
				if len(parts) > 5 {
					ver = parts[5]
				}
				switch {
				case ver != "*" && ver != "-" && ver != "":
					if versionOK(ver) && len(e.Exact) < 16 {
						e.Exact = append(e.Exact, ver)
					}
				case m.VersionEndExcluding != "" && versionOK(m.VersionEndExcluding):
					from := m.VersionStartIncluding
					if !versionOK(from) {
						from = "" // an exclusive start is widened to inclusive: a little more, never less
					}
					e.Affected = append(e.Affected, vuln.Range{From: from, Before: m.VersionEndExcluding})
				case m.VersionEndIncluding != "" && versionOK(m.VersionEndIncluding):
					// "up to X included" = [from, X) plus X itself.
					from := m.VersionStartIncluding
					if !versionOK(from) {
						from = ""
					}
					e.Affected = append(e.Affected, vuln.Range{From: from, Before: m.VersionEndIncluding})
					if len(e.Exact) < 16 {
						e.Exact = append(e.Exact, m.VersionEndIncluding)
					}
				}
			}
		}
	}
	if len(e.Affected) > 16 {
		e.Affected = e.Affected[:16]
	}
	if len(e.Affected)+len(e.Exact) == 0 {
		return vuln.Entry{}, Summary{}, false // "every version" or unreadable: not asserted
	}
	s := Summary{Published: published, LastModified: modified}
	for _, k := range []string{"cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"} {
		if ms := metrics[k]; len(ms) > 0 {
			s.CVSS, s.Vector = ms[0].CVSSData.BaseScore, ms[0].CVSSData.VectorString
			break
		}
	}
	if !(s.CVSS >= 0 && s.CVSS <= 10) {
		s.CVSS = 0
	}
	e.CVSS = s.CVSS
	for _, d := range descs {
		if d.Lang == "en" {
			s.Description = clip(d.Value, 600)
			break
		}
	}
	return e, s, true
}

func versionOK(v string) bool {
	if v == "" || len(v) > 64 {
		return false
	}
	for i, r := range v {
		ok := r >= '0' && r <= '9' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || (i > 0 && strings.ContainsRune(".+~_-", r))
		if !ok {
			return false
		}
	}
	return true
}

func clip(s string, n int) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 {
			return ' '
		}
		return r
	}, s)
	if len([]rune(s)) <= n {
		return s
	}
	return string([]rune(s)[:n-1]) + "…"
}
