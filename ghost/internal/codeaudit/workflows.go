// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package codeaudit

import (
	"path/filepath"
	"sort"
	"strings"
)

// CI identities (B30): GitHub Actions workflows and GitLab CI files. What
// a pipeline can do is decided by the identity it runs as: its token's
// permissions, the long-lived cloud keys it is given (which OIDC federation
// replaces by short-lived ones), the code it trusts (third-party actions
// pinned or not, pull requests from forks).

var workflowRules = []lineRule{
	{"CI-WRITE-ALL", "CWE-250", "high", "Le jeton du pipeline a tous les droits en écriture", "permissions: contents: read (au niveau du workflow), et n'élargir que par tâche", `^\s*permissions:\s*write-all\s*$`},
	{"CI-CLOUD-STATIC-KEY", "CWE-798", "medium", "Clé cloud de longue durée confiée au pipeline", "Fédération OIDC (permissions: id-token: write) : un jeton de quelques minutes à la place de la clé", `secrets\.(AWS_SECRET_ACCESS_KEY|AWS_ACCESS_KEY_ID|AZURE_CREDENTIALS|AZURE_CLIENT_SECRET|GCP_SA_KEY|GOOGLE_CREDENTIALS|GCLOUD_SERVICE_KEY)\b`},
	{"CI-UNPINNED-ACTION", "CWE-829", "low", "Action tierce non figée par empreinte", "uses: owner/action@<empreinte de 40 caractères> # vX.Y", `^\s*-?\s*uses:\s*[^./\s][^@\s]*@(?:[^\s#]{1,39}|[^0-9a-f\s#][^\s#]*)\s*(#.*)?$`},
	{"CI-SECRETS-INHERIT", "CWE-668", "medium", "Tous les secrets transmis à un workflow appelé", "Ne transmettre que les secrets nécessaires (secrets: NOM: ${{ secrets.NOM }})", `^\s*secrets:\s*inherit\s*$`},
}

func isWorkflow(path string) bool {
	p := filepath.ToSlash(path)
	return (strings.Contains(p, ".github/workflows/") && (strings.HasSuffix(p, ".yml") || strings.HasSuffix(p, ".yaml"))) ||
		filepath.Base(p) == ".gitlab-ci.yml"
}

func scanWorkflow(f File) []Issue {
	out := scanLines(f, workflowRules, false)
	text := string(f.Data)
	if strings.Contains(f.Path, ".github") {
		if !rx(`(?m)^permissions:`).MatchString(text) {
			out = append(out, Issue{ID: issueID("CI-NO-PERMISSIONS", f.Path, ""), Rule: "CI-NO-PERMISSIONS", Category: CatPlatform, CWE: "CWE-250", Severity: "medium",
				Title: "Droits du jeton du pipeline non limités (valeurs par défaut du dépôt)", File: f.Path, Line: 1, Snippet: snippet(f.Data, 1),
				Fix: "permissions: contents: read en tête du workflow", Source: "ghost"})
		}
		// pull_request_target runs with the base repository's secrets: checking
		// out the pull request's code then runs a stranger's code with them.
		if rx(`(?m)^\s*pull_request_target\s*:|on:\s*\[?[^\n]*pull_request_target`).MatchString(text) && rx(`github\.event\.pull_request\.head\.(sha|ref)|refs/pull/`).MatchString(text) {
			out = append(out, Issue{ID: issueID("CI-PR-TARGET-CHECKOUT", f.Path, ""), Rule: "CI-PR-TARGET-CHECKOUT", Category: CatPlatform, CWE: "CWE-829", Severity: "critical",
				Title: "Code d'une demande de fusion exécuté avec les secrets du dépôt (pull_request_target)", File: f.Path, Line: 1, Snippet: snippet(f.Data, 1),
				Fix: "Utiliser pull_request (sans secrets) pour construire le code proposé ; réserver pull_request_target aux actions qui n'exécutent pas ce code", Source: "ghost"})
		}
	}
	return out
}

// CIIdentity is what one pipeline file runs as (B30 inventory).
type CIIdentity struct {
	File    string   `json:"file"`
	Secrets []string `json:"secrets"`         // names of the secrets it reads
	OIDC    bool     `json:"oidc"`            // asks for a federated token (id-token: write)
	Write   []string `json:"write,omitempty"` // permissions granted in write
}

// CIIdentities inventories the identities of the pipelines under root.
func CIIdentities(files []File) []CIIdentity {
	var out []CIIdentity
	secretRE := rx(`secrets\.([A-Za-z_][A-Za-z0-9_]*)`)
	writeRE := rx(`(?m)^\s*([a-z-]+):\s*write\s*$`)
	for _, f := range files {
		if !isWorkflow(f.Path) {
			continue
		}
		id := CIIdentity{File: f.Path}
		seen := map[string]bool{}
		for _, m := range secretRE.FindAllStringSubmatch(string(f.Data), -1) {
			if !seen[m[1]] && m[1] != "GITHUB_TOKEN" {
				seen[m[1]] = true
				id.Secrets = append(id.Secrets, m[1])
			}
		}
		sort.Strings(id.Secrets)
		for _, m := range writeRE.FindAllStringSubmatch(string(f.Data), -1) {
			if m[1] == "id-token" {
				id.OIDC = true
				continue
			}
			id.Write = append(id.Write, m[1])
		}
		out = append(out, id)
	}
	return out
}
