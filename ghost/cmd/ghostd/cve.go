// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/cvefeed"
)

// osvMaxBytes bounds one OSV HTTP response.
const osvMaxBytes = 16 << 20

// cmdCVE is the vulnerability-feed updater (docs/ghost/MISE-A-JOUR-CVE.md).
// It is the network-allowed component that refreshes the OFFLINE data set the
// vuln engine reads (decision D40): it queries an international database (OSV),
// normalises to ghost.cvedata.v1, validates, and writes the file. The engine
// itself never touches the network. A run that fails or finds nothing leaves
// the previous file untouched.
func cmdCVE(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] != "update" {
		fmt.Fprintln(stderr, "usage: ghostd cve update -out CVEDATA.json [-packages ECO:NAME,...] [-from HOSTAUDIT.json]")
		return exitUsage
	}
	fs := newFlags("cve update", stderr)
	out := fs.String("out", "", "write the data set to this `file` (ghost.cvedata.v1); required")
	pkgsArg := fs.String("packages", "", "packages to look up: `ECO:NAME,...` (e.g. Debian:openssl,PyPI:django)")
	from := fs.String("from", "", "derive the packages from a host-audit report `file` (json), or - for standard input")
	sourceURL := fs.String("source-url", "https://api.osv.dev", "OSV API base `url`")
	timeout := fs.Duration("timeout", 2*time.Minute, "overall `timeout` for the whole update")
	if fs.Parse(args[1:]) != nil || fs.NArg() != 0 {
		return exitUsage
	}
	if *out == "" {
		fmt.Fprintln(stderr, "cve update needs -out FILE")
		return exitUsage
	}
	if !strings.HasPrefix(*sourceURL, "https://") {
		fmt.Fprintln(stderr, "cve update: -source-url must be https")
		return exitUsage
	}

	var pkgs []cvefeed.Package
	if p, err := parseCVEPackages(*pkgsArg); err != nil {
		return fail(stderr, err)
	} else {
		pkgs = append(pkgs, p...)
	}
	if *from != "" {
		raw, err := readSource(*from, os.Stdin)
		if err != nil {
			return fail(stderr, err)
		}
		fp, err := cvefeed.PackagesFromHostaudit(raw)
		if err != nil {
			return fail(stderr, err)
		}
		pkgs = append(pkgs, fp...)
	}
	if len(pkgs) == 0 {
		fmt.Fprintln(stderr, "cve update: give packages with -packages and/or -from (a host-audit report)")
		return exitUsage
	}

	ctx, cancel := context.WithTimeout(ctx, *timeout)
	defer cancel()
	up := cvefeed.Updater{Source: &osvSource{base: strings.TrimRight(*sourceURL, "/"), client: &http.Client{Timeout: 30 * time.Second}}}
	data, st, soft, err := up.Build(ctx, pkgs)
	for _, e := range soft {
		fmt.Fprintln(stderr, "note:", e)
	}
	if errors.Is(err, cvefeed.ErrNoData) {
		fmt.Fprintf(stderr, "cve update: no vulnerability found for the %d package(s) queried; previous data set left untouched\n", len(pkgs))
		return exitOK
	}
	if err != nil {
		return fail(stderr, err)
	}
	if err := os.WriteFile(*out, data, 0o600); err != nil { // #nosec G306 -- public CVE data, operator's path
		return fail(stderr, err)
	}
	fmt.Fprintf(stdout, "cve update: %s — %d entr(y/ies) from %d package(s), written to %s\n", st.Source, st.Entries, st.PackagesQueried, *out)
	return exitOK
}

func parseCVEPackages(arg string) ([]cvefeed.Package, error) {
	if strings.TrimSpace(arg) == "" {
		return nil, nil
	}
	var out []cvefeed.Package
	for _, f := range strings.Split(arg, ",") {
		f = strings.TrimSpace(f)
		if f == "" {
			continue
		}
		// Split on the LAST colon so the ecosystem may itself carry a release
		// (OSV versions OS ecosystems, e.g. "Debian:12:openssl").
		i := strings.LastIndex(f, ":")
		if i <= 0 || i == len(f)-1 {
			return nil, fmt.Errorf("invalid package %q (want ECOSYSTEM:NAME, e.g. PyPI:django or Debian:12:openssl)", f)
		}
		eco, name := strings.TrimSpace(f[:i]), strings.TrimSpace(f[i+1:])
		if eco == "" || name == "" {
			return nil, fmt.Errorf("invalid package %q (want ECOSYSTEM:NAME)", f)
		}
		out = append(out, cvefeed.Package{Ecosystem: strings.TrimSpace(eco), Name: strings.TrimSpace(name)})
	}
	return out, nil
}

// osvSource queries OSV's /v1/query endpoint over HTTPS. Bounded and
// context-aware; it is the only part of the feed that reaches the network.
type osvSource struct {
	base   string
	client *http.Client
}

func (s *osvSource) Name() string { return "OSV (" + s.base + ")" }

func (s *osvSource) Query(ctx context.Context, pkg cvefeed.Package) ([]byte, error) {
	body, err := json.Marshal(map[string]any{
		"package": map[string]string{"ecosystem": pkg.Ecosystem, "name": pkg.Name},
	})
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.base+"/v1/query", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	resp, err := s.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("osv: HTTP %d", resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, osvMaxBytes+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > osvMaxBytes {
		return nil, errors.New("osv: response too large")
	}
	return raw, nil
}
