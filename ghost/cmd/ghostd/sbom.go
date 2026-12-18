// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"runtime/debug"
	"sort"
	"time"
)

// cmdSBOM emits a software bill of materials (CycloneDX 1.5, JSON) for this
// GHOST binary from the module information the Go toolchain embeds at build
// time (debug.ReadBuildInfo). It lists the main module and every dependency
// with its version, so a vulnerable component in a release can be found later
// (E20, supply chain). Offline and deterministic; no network.
func cmdSBOM(_ context.Context, args []string, stdout, stderr io.Writer) int {
	fs := newFlags("sbom", stderr)
	pretty := fs.Bool("pretty", true, "indent the JSON output")
	if err := fs.Parse(args); err != nil {
		return exitUsage
	}
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return fail(stderr, fmt.Errorf("no build information embedded (built with -buildvcs=false or trimmed?)"))
	}
	doc := buildSBOM(info, time.Now())
	var b []byte
	var err error
	if *pretty {
		b, err = json.MarshalIndent(doc, "", "  ")
	} else {
		b, err = json.Marshal(doc)
	}
	if err != nil {
		return fail(stderr, err)
	}
	fmt.Fprintln(stdout, string(b))
	return exitOK
}

// cdxComponent is one CycloneDX component.
type cdxComponent struct {
	Type    string `json:"type"`
	Name    string `json:"name"`
	Version string `json:"version,omitempty"`
	PURL    string `json:"purl,omitempty"`
	BOMRef  string `json:"bom-ref,omitempty"`
}

// cdxDocument is the minimal CycloneDX 1.5 shape we emit.
type cdxDocument struct {
	BOMFormat    string `json:"bomFormat"`
	SpecVersion  string `json:"specVersion"`
	Version      int    `json:"version"`
	SerialNumber string `json:"serialNumber"`
	Metadata     struct {
		Timestamp string         `json:"timestamp"`
		Tools     []cdxComponent `json:"tools"`
		Component cdxComponent   `json:"component"`
	} `json:"metadata"`
	Components []cdxComponent `json:"components"`
}

func buildSBOM(info *debug.BuildInfo, now time.Time) cdxDocument {
	var doc cdxDocument
	doc.BOMFormat = "CycloneDX"
	doc.SpecVersion = "1.5"
	doc.Version = 1
	doc.Metadata.Timestamp = now.UTC().Format(time.RFC3339)

	main := cdxComponent{Type: "application", Name: info.Main.Path, Version: info.Main.Version}
	if main.Name == "" {
		main.Name = "github.com/SamGhosted/SENTINEL/ghost"
	}
	main.BOMRef = main.Name
	doc.Metadata.Component = main
	doc.Metadata.Tools = []cdxComponent{{Type: "application", Name: "ghostd sbom", Version: info.GoVersion}}

	// Deterministic serial number: a digest of the module graph, not random,
	// so the same build always yields the same SBOM (reproducible builds).
	h := sha256.New()
	h.Write([]byte(main.Name + "@" + main.Version + "\n"))

	seen := map[string]bool{}
	for _, d := range info.Deps {
		dep := d
		if dep.Replace != nil {
			dep = dep.Replace
		}
		key := dep.Path + "@" + dep.Version
		if seen[key] || dep.Path == "" {
			continue
		}
		seen[key] = true
		h.Write([]byte(key + "\n"))
		doc.Components = append(doc.Components, cdxComponent{
			Type:    "library",
			Name:    dep.Path,
			Version: dep.Version,
			PURL:    "pkg:golang/" + dep.Path + "@" + dep.Version,
			BOMRef:  key,
		})
	}
	sort.Slice(doc.Components, func(i, j int) bool { return doc.Components[i].BOMRef < doc.Components[j].BOMRef })
	doc.SerialNumber = "urn:uuid:" + sbomUUIDFromDigest(h.Sum(nil))
	return doc
}

// sbomUUIDFromDigest formats the first 16 bytes of a digest as a UUID so the
// serial number is stable for a given module graph.
func sbomUUIDFromDigest(d []byte) string {
	var b [16]byte
	copy(b[:], d)
	b[6] = (b[6] & 0x0f) | 0x40 // version 4 shape
	b[8] = (b[8] & 0x3f) | 0x80 // variant
	s := hex.EncodeToString(b[:])
	return s[0:8] + "-" + s[8:12] + "-" + s[12:16] + "-" + s[16:20] + "-" + s[20:32]
}
