// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

// Package supply checks software integrity (B31): is what runs what was
// approved, built by the expected workflow, from dependencies that are
// still maintained?
//
//   - Approved artifacts come from in-toto / SLSA provenance statements,
//     signed in a DSSE envelope with Ed25519 keys the client trusts
//     (crypto/ed25519; the envelope encoding is the DSSE specification's
//     pre-authentication encoding, no cryptography of its own).
//   - Deployed artifacts are fingerprinted with SHA-256 (files) or given
//     by digest (container images).
//   - Dependencies come from the SBOM (codeaudit components) and an offline
//     record of their last release.
package supply

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/SamGhosted/SENTINEL/ghost/internal/pqsig"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Artifact is an approved artifact: its name, digest and how it was built.
type Artifact struct {
	Name    string `json:"name"`
	SHA256  string `json:"sha256"`
	Builder string `json:"builder,omitempty"` // builder / workflow identity
	Source  string `json:"source,omitempty"`  // repository@commit
	KeyID   string `json:"key_id,omitempty"`  // key that signed the provenance
}

// Envelope is a DSSE envelope.
type Envelope struct {
	PayloadType string `json:"payloadType"`
	Payload     string `json:"payload"` // base64
	Signatures  []struct {
		KeyID string `json:"keyid"`
		Sig   string `json:"sig"` // base64
	} `json:"signatures"`
}

// InTotoType is the payload type of in-toto statements.
const InTotoType = "application/vnd.in-toto+json"

// pae is DSSE's pre-authentication encoding (DSSE v1 specification).
func pae(typ string, body []byte) []byte {
	return []byte("DSSEv1 " + strconv.Itoa(len(typ)) + " " + typ + " " + strconv.Itoa(len(body)) + " " + string(body))
}

type statement struct {
	Type    string `json:"_type"`
	Subject []struct {
		Name   string            `json:"name"`
		Digest map[string]string `json:"digest"`
	} `json:"subject"`
	PredicateType string          `json:"predicateType"`
	Predicate     json.RawMessage `json:"predicate"`
}

// slsaV1 and slsaV02 are the parts of the SLSA provenance read here.
type slsaV1 struct {
	BuildDefinition struct {
		ResolvedDependencies []struct {
			URI    string            `json:"uri"`
			Digest map[string]string `json:"digest"`
		} `json:"resolvedDependencies"`
	} `json:"buildDefinition"`
	RunDetails struct {
		Builder struct {
			ID string `json:"id"`
		} `json:"builder"`
	} `json:"runDetails"`
	// v0.2
	Builder struct {
		ID string `json:"id"`
	} `json:"builder"`
	Invocation struct {
		ConfigSource struct {
			URI    string            `json:"uri"`
			Digest map[string]string `json:"digest"`
		} `json:"configSource"`
	} `json:"invocation"`
}

// ErrSignature: the provenance is not signed by a trusted key.
var ErrSignature = errors.New("supply: provenance not signed by a trusted key")

// ReadProvenance verifies a DSSE envelope with the trusted keys (key ID →
// Ed25519 public key) and returns the artifacts it describes.
func ReadProvenance(raw []byte, keys map[string]ed25519.PublicKey) ([]Artifact, error) {
	var env Envelope
	if err := json.Unmarshal(raw, &env); err != nil || env.PayloadType != InTotoType {
		return nil, errors.New("supply: not a DSSE envelope of an in-toto statement")
	}
	body, err := base64.StdEncoding.DecodeString(env.Payload)
	if err != nil {
		return nil, errors.New("supply: unreadable payload")
	}
	signer := ""
	for _, s := range env.Signatures {
		k, ok := keys[s.KeyID]
		sig, err := base64.StdEncoding.DecodeString(s.Sig)
		if ok && err == nil && pqsig.VerifyAny(k, "ghost.supply.v1", pae(env.PayloadType, body), sig) {
			signer = s.KeyID
			break
		}
	}
	if signer == "" {
		return nil, ErrSignature
	}
	var st statement
	if err := json.Unmarshal(body, &st); err != nil || !strings.HasPrefix(st.Type, "https://in-toto.io/Statement/") {
		return nil, errors.New("supply: not an in-toto statement")
	}
	var p slsaV1
	_ = json.Unmarshal(st.Predicate, &p)
	builder := p.RunDetails.Builder.ID
	if builder == "" {
		builder = p.Builder.ID
	}
	source := ""
	if d := p.BuildDefinition.ResolvedDependencies; len(d) > 0 {
		source = d[0].URI + "@" + d[0].Digest["gitCommit"] + d[0].Digest["sha1"]
	} else if c := p.Invocation.ConfigSource; c.URI != "" {
		source = c.URI + "@" + c.Digest["sha1"]
	}
	var out []Artifact
	for _, s := range st.Subject {
		if d := strings.ToLower(s.Digest["sha256"]); len(d) == 64 {
			out = append(out, Artifact{Name: s.Name, SHA256: d, Builder: builder, Source: strings.TrimSuffix(source, "@"), KeyID: signer})
		}
	}
	return out, nil
}

// Deployed is an artifact found running or installed.
type Deployed struct {
	Name   string `json:"name"`
	SHA256 string `json:"sha256"`
	Where  string `json:"where"`
}

// HashFiles fingerprints the regular files under dir (names relative to
// dir), without following symbolic links.
func HashFiles(dir string) ([]Deployed, error) {
	var out []Deployed
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()
	err = filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() || !d.Type().IsRegular() {
			return nil
		}
		if len(out) >= 100000 {
			return errors.New("supply: too many files")
		}
		rel, err := filepath.Rel(dir, path)
		if err != nil {
			return nil
		}
		f, err := root.Open(rel) // confined to dir: no symbolic link escapes it
		if err != nil {
			return nil
		}
		defer func() { _ = f.Close() }()
		h := sha256.New()
		if _, err := io.Copy(h, f); err != nil {
			return nil
		}
		out = append(out, Deployed{Name: filepath.ToSlash(rel), SHA256: hex.EncodeToString(h.Sum(nil)), Where: path})
		return nil
	})
	return out, err
}

// Finding is one integrity problem.
type Finding struct {
	Rule     string `json:"rule"`
	Severity string `json:"severity"`
	Name     string `json:"name"`
	Title    string `json:"title"`
	Detail   string `json:"detail"`
	Fix      string `json:"fix"`
}

// Policy is what the client accepts.
type Policy struct {
	// Builders are the accepted builder / workflow identities (prefixes,
	// e.g. "https://github.com/acme/app/.github/workflows/release.yml@").
	Builders []string `json:"builders"`
	// Names restricts the check to deployed artifacts with an approved
	// name (others are not part of the application); empty: every
	// deployed artifact must be approved.
	OnlyApprovedNames bool `json:"only_approved_names,omitempty"`
}

// Check compares what is deployed with what was approved.
func Check(approved []Artifact, deployed []Deployed, p Policy) []Finding {
	var out []Finding
	byName := map[string][]Artifact{}
	byDigest := map[string]Artifact{}
	for _, a := range approved {
		byName[a.Name] = append(byName[a.Name], a)
		byDigest[a.SHA256] = a
		if len(p.Builders) > 0 && !hasPrefix(a.Builder, p.Builders) {
			out = append(out, Finding{"SUPPLY-BUILDER", "high", a.Name, "Artefact construit par un workflow non reconnu",
				fmt.Sprintf("constructeur %q", a.Builder), "Ne déployer que ce que construit le workflow de publication déclaré (policy.builders)."})
		}
	}
	for _, d := range deployed {
		if _, ok := byDigest[d.SHA256]; ok {
			continue
		}
		if as, ok := byName[d.Name]; ok {
			out = append(out, Finding{"SUPPLY-SUBSTITUTED", "critical", d.Name, "L'artefact déployé n'est pas celui qui a été approuvé",
				fmt.Sprintf("déployé %s (%s), approuvé %s", d.SHA256[:16], d.Where, as[0].SHA256[:16]),
				"Arrêter le déploiement, conserver l'artefact pour analyse, redéployer l'artefact approuvé et chercher par où il a été remplacé."})
			continue
		}
		if !p.OnlyApprovedNames {
			out = append(out, Finding{"SUPPLY-UNAPPROVED", "medium", d.Name, "Artefact déployé sans provenance approuvée",
				d.Where, "Le construire par le workflow de publication (provenance signée) ou le retirer."})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		return rank(out[i].Severity) < rank(out[j].Severity) || rank(out[i].Severity) == rank(out[j].Severity) && out[i].Name < out[j].Name
	})
	return out
}

// Dependency is one SBOM component with its last known release.
type Dependency struct {
	PURL        string    `json:"purl"`
	LastRelease time.Time `json:"last_release"`
	Archived    bool      `json:"archived,omitempty"` // source repository archived
	Deprecated  bool      `json:"deprecated,omitempty"`
}

// Abandoned flags the dependencies with no release for years, archived or
// deprecated (offline record: the registries are read by the operator's
// tooling, not by GHOST during a check).
func Abandoned(deps []Dependency, now time.Time, years int) []Finding {
	if years <= 0 {
		years = 2
	}
	var out []Finding
	for _, d := range deps {
		switch {
		case d.Deprecated:
			out = append(out, Finding{"SUPPLY-DEPRECATED", "medium", d.PURL, "Dépendance déclarée obsolète par ses auteurs", "", "Remplacer par l'alternative recommandée."})
		case d.Archived:
			out = append(out, Finding{"SUPPLY-ARCHIVED", "medium", d.PURL, "Dépôt source de la dépendance archivé", "", "Plus aucune correction de sécurité : remplacer ou reprendre la maintenance."})
		case !d.LastRelease.IsZero() && d.LastRelease.AddDate(years, 0, 0).Before(now):
			out = append(out, Finding{"SUPPLY-STALE", "low", d.PURL, "Dépendance sans nouvelle version depuis longtemps",
				"dernière version le " + d.LastRelease.Format("2006-01-02"), "Vérifier qu'elle est encore maintenue ; prévoir un remplacement."})
		}
	}
	return out
}

func hasPrefix(s string, ps []string) bool {
	for _, p := range ps {
		if p != "" && strings.HasPrefix(s, p) {
			return true
		}
	}
	return false
}

func rank(s string) int {
	return map[string]int{"critical": 0, "high": 1, "medium": 2, "low": 3}[s]
}
