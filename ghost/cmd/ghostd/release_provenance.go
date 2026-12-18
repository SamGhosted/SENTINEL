// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"
)

// provenanceFile is the name of a release's build provenance. It is listed
// in SHA256SUMS, so the release signature covers it: no separate signature.
const provenanceFile = "ghost-provenance.json"

// The provenance follows the in-toto Statement v1 layout with a SLSA
// provenance v1 predicate (https://slsa.dev/provenance/v1): which files,
// built from which commit, by which workflow, with which toolchain and
// flags. It is a record, signed through the checksum list; it proves what
// the build declared, not that the builder was honest (SLSA level 1).
type provenance struct {
	Type          string              `json:"_type"`
	Subject       []provenanceSubject `json:"subject"`
	PredicateType string              `json:"predicateType"`
	Predicate     struct {
		BuildDefinition struct {
			BuildType          string            `json:"buildType"`
			ExternalParameters map[string]string `json:"externalParameters"`
			ResolvedDeps       []provenanceDep   `json:"resolvedDependencies"`
		} `json:"buildDefinition"`
		RunDetails struct {
			Builder  struct{ ID string } `json:"builder"`
			Metadata struct {
				InvocationID string `json:"invocationId,omitempty"`
				StartedOn    string `json:"startedOn"`
			} `json:"metadata"`
		} `json:"runDetails"`
	} `json:"predicate"`
}

type provenanceSubject struct {
	Name   string            `json:"name"`
	Digest map[string]string `json:"digest"`
}

type provenanceDep struct {
	URI    string            `json:"uri"`
	Digest map[string]string `json:"digest,omitempty"`
}

const (
	inTotoStatement   = "https://in-toto.io/Statement/v1"
	slsaProvenanceV1  = "https://slsa.dev/provenance/v1"
	ghostBuildType    = "https://github.com/SamGhosted/SENTINEL/ghost/release/v1"
	defaultBuildFlags = "CGO_ENABLED=0 -trimpath -buildvcs=true -ldflags=-s -w -buildid="
)

// releaseProvenance writes the provenance of every file in dir (except the
// checksum list, its signature and the provenance itself). The build facts
// come from the CI environment (GITHUB_*), never from the files.
func releaseProvenance(args []string, stdout, stderr io.Writer) int {
	fs := newFlags("release provenance", stderr)
	dir := fs.String("dir", "", "directory of the release files")
	version := fs.String("version", "", "release version, e.g. v0.1.0")
	flags := fs.String("build-flags", defaultBuildFlags, "build flags used")
	if fs.Parse(args) != nil || *dir == "" || *version == "" {
		fmt.Fprintln(stderr, "usage: ghostd release provenance -dir DIR -version vX.Y.Z [-build-flags FLAGS]")
		return exitUsage
	}
	commit := os.Getenv("GITHUB_SHA")
	if commit == "" {
		return fail(stderr, errors.New("GITHUB_SHA is not set: provenance is written by the release workflow, from the commit it builds"))
	}
	entries, err := os.ReadDir(*dir)
	if err != nil {
		return fail(stderr, err)
	}
	var p provenance
	p.Type, p.PredicateType = inTotoStatement, slsaProvenanceV1
	for _, e := range entries {
		n := e.Name()
		if e.IsDir() || n == "SHA256SUMS" || n == "SHA256SUMS.sig" || n == provenanceFile {
			continue
		}
		b, err := os.ReadFile(filepath.Join(*dir, n)) // #nosec G304 -- the release directory being built
		if err != nil {
			return fail(stderr, err)
		}
		s := sha256.Sum256(b)
		p.Subject = append(p.Subject, provenanceSubject{Name: n, Digest: map[string]string{"sha256": hex.EncodeToString(s[:])}})
	}
	if len(p.Subject) == 0 {
		return fail(stderr, errors.New("no file to describe"))
	}
	sort.Slice(p.Subject, func(i, j int) bool { return p.Subject[i].Name < p.Subject[j].Name })
	bd := &p.Predicate.BuildDefinition
	bd.BuildType = ghostBuildType
	bd.ExternalParameters = map[string]string{
		"version": *version, "repository": os.Getenv("GITHUB_REPOSITORY"), "ref": os.Getenv("GITHUB_REF"),
		"workflow": os.Getenv("GITHUB_WORKFLOW_REF"), "go": runtime.Version(), "build_flags": *flags,
	}
	repo := os.Getenv("GITHUB_REPOSITORY")
	if repo == "" {
		repo = "SamGhosted/SENTINEL"
	}
	bd.ResolvedDeps = []provenanceDep{{URI: "git+https://github.com/" + repo + "@" + os.Getenv("GITHUB_REF"), Digest: map[string]string{"gitCommit": commit}}}
	rd := &p.Predicate.RunDetails
	rd.Builder.ID = "https://github.com/" + repo + "/.github/workflows/ghost-release.yml"
	if id := os.Getenv("GITHUB_RUN_ID"); id != "" {
		rd.Metadata.InvocationID = "https://github.com/" + repo + "/actions/runs/" + id
	}
	rd.Metadata.StartedOn = time.Now().UTC().Format(time.RFC3339)
	out, _ := json.MarshalIndent(p, "", "  ")
	if err := os.WriteFile(filepath.Join(*dir, provenanceFile), append(out, '\n'), 0o644); err != nil { // #nosec G306 -- public release file
		return fail(stderr, err)
	}
	fmt.Fprintf(stdout, "provenance of %d file(s), commit %s -> %s\n", len(p.Subject), commit, provenanceFile)
	return exitOK
}

// checkProvenance cross-checks the provenance with the checksum list it is
// signed through: every subject must be a listed file with the same digest,
// and every listed file but the provenance must be a subject. It returns the
// commit the release was built from.
func checkProvenance(raw []byte, listed map[string]string) (string, error) {
	var p provenance
	if err := json.Unmarshal(raw, &p); err != nil {
		return "", errors.New("unreadable provenance")
	}
	if p.Type != inTotoStatement || p.PredicateType != slsaProvenanceV1 {
		return "", errors.New("provenance: unexpected statement or predicate type")
	}
	seen := map[string]bool{}
	for _, s := range p.Subject {
		want, ok := listed[s.Name]
		if !ok || !strings.EqualFold(want, s.Digest["sha256"]) {
			return "", fmt.Errorf("provenance: %s does not match the signed checksum list", s.Name)
		}
		seen[s.Name] = true
	}
	for name := range listed {
		if name != provenanceFile && !seen[name] {
			return "", fmt.Errorf("provenance: %s is released but not described", name)
		}
	}
	commit := ""
	for _, d := range p.Predicate.BuildDefinition.ResolvedDeps {
		commit = d.Digest["gitCommit"]
	}
	if commit == "" {
		return "", errors.New("provenance: no source commit")
	}
	return commit, nil
}
