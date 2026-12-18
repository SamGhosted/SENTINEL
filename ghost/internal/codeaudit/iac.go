// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package codeaudit

import (
	"strings"
)

// Platform files: Dockerfile and Kubernetes manifests.

type lineRule struct {
	id, cwe, sev, title, fix string
	re                       string
}

var dockerRules = []lineRule{
	{"DOCKER-LATEST", "CWE-1357", "low", "Image de base sans version fixée", "FROM image:1.2.3 (ou par empreinte @sha256:…)", `(?i)^\s*FROM\s+[^\s:@]+(:latest)?(\s+AS\s+\S+)?\s*$`},
	{"DOCKER-ROOT", "CWE-250", "medium", "Le conteneur tourne en root", "USER 10001 (un compte sans privilège) avant ENTRYPOINT", `(?i)^\s*USER\s+(root|0)(:\S+)?\s*$`},
	{"DOCKER-ADD-URL", "CWE-494", "medium", "Téléchargement par ADD sans vérification", "curl avec vérification d'empreinte, ou COPY d'un fichier vérifié", `(?i)^\s*ADD\s+https?://`},
	{"DOCKER-CURL-SH", "CWE-494", "high", "Script téléchargé et exécuté directement", "Télécharger, vérifier l'empreinte, puis exécuter", `(?i)(curl|wget)[^|]*\|\s*(sudo\s+)?(ba)?sh`},
	{"DOCKER-SECRET-ENV", "CWE-798", "high", "Secret écrit dans l'image (ENV ou ARG)", "Secret fourni à l'exécution (secrets Docker, --mount=type=secret)", `(?i)^\s*(ENV|ARG)\s+\S*(PASSWORD|PASSWD|SECRET|TOKEN|API_?KEY|PRIVATE_KEY)\S*[\s=]+\S+`},
	{"DOCKER-SSH", "CWE-284", "medium", "Serveur SSH dans le conteneur", "Supprimer sshd ; utiliser docker exec ou kubectl exec", `(?i)(apt-get|apk|yum|dnf)[^\n]*install[^\n]*openssh-server|EXPOSE\s+22\b`},
}

var k8sRules = []lineRule{
	{"K8S-PRIVILEGED", "CWE-250", "critical", "Conteneur privilégié", "privileged: false", `^\s*privileged:\s*true`},
	{"K8S-HOSTNET", "CWE-668", "high", "Pod sur le réseau de l'hôte", "hostNetwork: false", `^\s*hostNetwork:\s*true`},
	{"K8S-HOSTPID", "CWE-668", "high", "Pod partageant les processus de l'hôte", "hostPID: false et hostIPC: false", `^\s*host(PID|IPC):\s*true`},
	{"K8S-ESCALATION", "CWE-250", "medium", "Élévation de privilèges autorisée", "allowPrivilegeEscalation: false", `^\s*allowPrivilegeEscalation:\s*true`},
	{"K8S-RUNASROOT", "CWE-250", "medium", "Conteneur lancé en root", "runAsNonRoot: true et runAsUser: 10001", `^\s*runAsUser:\s*0\s*$|^\s*runAsNonRoot:\s*false`},
	{"K8S-HOSTPATH", "CWE-668", "high", "Répertoire de l'hôte monté dans le pod", "Volume persistant ou emptyDir au lieu de hostPath", `^\s*hostPath:\s*$`},
	{"K8S-CAP-ADD", "CWE-250", "high", "Capacités système ajoutées (SYS_ADMIN, NET_ADMIN, ALL)", "capabilities: drop: [\"ALL\"] et n'ajouter que le nécessaire", `(SYS_ADMIN|NET_ADMIN|"ALL"|\bALL\b)\s*\]?\s*$`},
	{"K8S-SECRET-ENV", "CWE-798", "high", "Secret en clair dans une variable du manifeste", "valueFrom: secretKeyRef", `(?i)name:\s*\S*(PASSWORD|SECRET|TOKEN|API_?KEY)\S*\s*\n\s*value:\s*\S+`},
}

func scanLines(f File, rules []lineRule, whole bool) []Issue {
	var out []Issue
	text := string(f.Data)
	lines := strings.Split(text, "\n")
	for _, r := range rules {
		re := rx(`(?m)` + r.re)
		if whole {
			for _, loc := range re.FindAllStringIndex(text, -1) {
				line := strings.Count(text[:loc[0]], "\n") + 1
				out = append(out, Issue{ID: issueID(r.id, f.Path, snippet(f.Data, line)), Rule: r.id, Category: CatPlatform, CWE: r.cwe, Severity: r.sev, Title: r.title,
					File: f.Path, Line: line, Snippet: snippet(f.Data, line), Fix: r.fix, Source: "ghost"})
			}
			continue
		}
		for i, ln := range lines {
			if re.MatchString(ln) {
				out = append(out, Issue{ID: issueID(r.id, f.Path, ln), Rule: r.id, Category: CatPlatform, CWE: r.cwe, Severity: r.sev, Title: r.title,
					File: f.Path, Line: i + 1, Snippet: snippet(f.Data, i+1), Fix: r.fix, Source: "ghost"})
			}
		}
	}
	return out
}

func scanDockerfile(f File) []Issue {
	out := scanLines(f, dockerRules, false)
	// No USER at all: root by default.
	if !rx(`(?mi)^\s*USER\s+`).Match(f.Data) && rx(`(?mi)^\s*FROM\s+`).Match(f.Data) && !rx(`(?mi)^\s*FROM\s+scratch\b`).Match(f.Data) {
		out = append(out, Issue{ID: issueID("DOCKER-NO-USER", f.Path, ""), Rule: "DOCKER-NO-USER", Category: CatPlatform, CWE: "CWE-250", Severity: "medium",
			Title: "Aucun compte non privilégié : le conteneur tourne en root", File: f.Path, Line: 1, Snippet: snippet(f.Data, 1),
			Fix: "USER 10001 avant ENTRYPOINT", Source: "ghost"})
	}
	return out
}

func isKubernetes(data []byte) bool {
	return rx(`(?m)^apiVersion:\s*\S+`).Match(data) && rx(`(?m)^kind:\s*(Pod|Deployment|StatefulSet|DaemonSet|Job|CronJob|ReplicaSet)\b`).Match(data)
}

func scanKubernetes(f File) []Issue {
	if !isKubernetes(f.Data) {
		return nil
	}
	return scanLines(f, k8sRules, true)
}
