// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package toolimport

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/SamGhosted/SENTINEL/ghost/internal/finding"
)

type collector struct {
	r       Result
	o       Options
	targets map[string]bool
}

func newCollector(tool string, raw []byte, o Options) *collector {
	return &collector{r: Result{Tool: tool, ReportSHA: digest(raw), Remedies: map[string]string{}}, o: o, targets: map[string]bool{}}
}

func (c *collector) add(technique, tgt, rl, ttl, key string, sev finding.Severity, conf finding.Confidence, pointer, excerpt, remedy string) error {
	f, err := finding.New(finding.Draft{
		Engine: c.r.Tool, Technique: technique, Target: tgt, Rule: rl, Title: ttl, Key: key,
		Severity: sev, Confidence: conf, ObservedAt: c.o.ObservedAt,
		EvidenceOf: finding.Evidence{Ref: finding.Ref(c.r.ReportSHA, pointer), SHA256: finding.Digest(excerpt)},
	})
	if err != nil {
		return err
	}
	c.r.Findings = append(c.r.Findings, f)
	c.targets[tgt] = true
	if remedy = strings.TrimSpace(remedy); remedy != "" {
		if len(remedy) > 2000 {
			remedy = remedy[:2000]
		}
		c.r.Remedies[rl] = remedy
	}
	return nil
}

func (c *collector) done() Result {
	finding.Sort(c.r.Findings)
	for t := range c.targets {
		c.r.Targets = append(c.r.Targets, t)
	}
	sort.Strings(c.r.Targets)
	return c.r
}

// ---- Trivy (trivy … --format json) ----

type trivyReport struct {
	ArtifactName string `json:"ArtifactName"`
	Results      []struct {
		Target          string `json:"Target"`
		Class           string `json:"Class"`
		Vulnerabilities []struct {
			VulnerabilityID  string `json:"VulnerabilityID"`
			PkgName          string `json:"PkgName"`
			InstalledVersion string `json:"InstalledVersion"`
			FixedVersion     string `json:"FixedVersion"`
			Severity         string `json:"Severity"`
			Title            string `json:"Title"`
		} `json:"Vulnerabilities"`
		Misconfigurations []struct {
			ID         string `json:"ID"`
			Title      string `json:"Title"`
			Severity   string `json:"Severity"`
			Status     string `json:"Status"`
			Resolution string `json:"Resolution"`
		} `json:"Misconfigurations"`
		Secrets []struct {
			RuleID    string `json:"RuleID"`
			Title     string `json:"Title"`
			Severity  string `json:"Severity"`
			StartLine int    `json:"StartLine"`
			// Match (the secret itself) is deliberately not decoded.
		} `json:"Secrets"`
	} `json:"Results"`
}

func trivySeverity(s string) finding.Severity {
	switch strings.ToUpper(s) {
	case "CRITICAL", "HIGH":
		return finding.High
	case "MEDIUM":
		return finding.Medium
	case "LOW":
		return finding.Low
	}
	return finding.Info
}

func importTrivy(raw []byte, o Options) (Result, error) {
	var rep trivyReport
	if err := json.Unmarshal(raw, &rep); err != nil {
		return Result{}, fmt.Errorf("toolimport: not a Trivy JSON report: %w", err)
	}
	if rep.ArtifactName == "" {
		return Result{}, fmt.Errorf("toolimport: the Trivy report names no artifact")
	}
	c := newCollector(Trivy, raw, o)
	if !o.Scope.AllowsArtifact(rep.ArtifactName) {
		for _, r := range rep.Results {
			c.r.OutOfScope += len(r.Vulnerabilities) + len(r.Misconfigurations) + len(r.Secrets)
		}
		return c.done(), nil
	}
	for i, r := range rep.Results {
		tgt := target("artifact", rep.ArtifactName+"/"+r.Target)
		for j, v := range r.Vulnerabilities {
			fix := "no fixed version published yet: mitigate or replace the component"
			if v.FixedVersion != "" {
				fix = "upgrade " + v.PkgName + " to " + v.FixedVersion + " or later"
			}
			err := c.add(Techniques[Trivy], tgt, rule("TRIVY", v.VulnerabilityID),
				title(v.VulnerabilityID, "in", v.PkgName, v.InstalledVersion, "-", v.Title),
				v.PkgName+"@"+v.InstalledVersion, trivySeverity(v.Severity), finding.Probable,
				fmt.Sprintf("/Results/%d/Vulnerabilities/%d", i, j), v.VulnerabilityID+"\x00"+v.PkgName+"\x00"+v.InstalledVersion, fix)
			if err != nil {
				return Result{}, err
			}
		}
		for j, m := range r.Misconfigurations {
			if strings.ToUpper(m.Status) != "FAIL" {
				c.r.Skipped++
				continue
			}
			if err := c.add(Techniques[Trivy], tgt, rule("TRIVY", m.ID), title(m.Title), m.ID, trivySeverity(m.Severity), finding.Confirmed,
				fmt.Sprintf("/Results/%d/Misconfigurations/%d", i, j), m.ID+"\x00"+r.Target, m.Resolution); err != nil {
				return Result{}, err
			}
		}
		for j, s := range r.Secrets {
			// The secret's value is never decoded nor kept: rule, file, line.
			if err := c.add(Techniques[Trivy], tgt, rule("TRIVY-SECRET", s.RuleID), title("Secret in source:", s.Title, "line", strconv.Itoa(s.StartLine)),
				s.RuleID+"\x00"+strconv.Itoa(s.StartLine), trivySeverity(s.Severity), finding.Probable,
				fmt.Sprintf("/Results/%d/Secrets/%d", i, j), s.RuleID+"\x00"+r.Target+"\x00"+strconv.Itoa(s.StartLine),
				"revoke and rotate the secret, remove it from the code and its history, store it in a secrets manager"); err != nil {
				return Result{}, err
			}
		}
	}
	return c.done(), nil
}

// ---- OWASP ZAP (traditional JSON report) ----

type zapReport struct {
	Site []struct {
		Name   string `json:"@name"`
		Host   string `json:"@host"`
		Alerts []struct {
			PluginID   string `json:"pluginid"`
			AlertRef   string `json:"alertRef"`
			Name       string `json:"name"`
			Alert      string `json:"alert"`
			RiskCode   string `json:"riskcode"`
			Confidence string `json:"confidence"`
			Solution   string `json:"solution"`
			CWE        string `json:"cweid"`
			Instances  []struct {
				URI    string `json:"uri"`
				Method string `json:"method"`
			} `json:"instances"`
		} `json:"alerts"`
	} `json:"site"`
}

func importZAP(raw []byte, o Options) (Result, error) {
	var rep zapReport
	if err := json.Unmarshal(raw, &rep); err != nil {
		return Result{}, fmt.Errorf("toolimport: not a ZAP JSON report: %w", err)
	}
	c := newCollector(ZAP, raw, o)
	for i, s := range rep.Site {
		host := s.Host
		if host == "" {
			host = hostOf(s.Name)
		}
		if !o.Scope.AllowsHost(host) {
			c.r.OutOfScope += len(s.Alerts)
			continue
		}
		for j, a := range s.Alerts {
			sev := map[string]finding.Severity{"3": finding.High, "2": finding.Medium, "1": finding.Low, "0": finding.Info}[a.RiskCode]
			if sev == "" {
				return Result{}, fmt.Errorf("toolimport: ZAP alert %s: unknown riskcode %q", a.PluginID, a.RiskCode)
			}
			var conf finding.Confidence
			switch a.Confidence {
			case "0": // ZAP's own "false positive"
				c.r.Skipped++
				continue
			case "1":
				conf = finding.Theoretical
			case "2":
				conf = finding.Probable
			default:
				conf = finding.Confirmed
			}
			id := a.AlertRef
			if id == "" {
				id = a.PluginID
			}
			name := a.Name
			if name == "" {
				name = a.Alert
			}
			// One finding per alert and host; the instances only count.
			uris := make([]string, 0, len(a.Instances))
			for _, in := range a.Instances {
				if h := hostOf(in.URI); h != "" && !o.Scope.AllowsHost(h) {
					continue
				}
				uris = append(uris, in.Method+" "+in.URI)
			}
			sort.Strings(uris)
			if err := c.add(Techniques[ZAP], target("web", host), rule("ZAP", id), title(name),
				id, sev, conf, fmt.Sprintf("/site/%d/alerts/%d", i, j), strings.Join(uris, "\n"), a.Solution); err != nil {
				return Result{}, err
			}
		}
	}
	return c.done(), nil
}

// ---- Nuclei (-jsonl) ----

type nucleiResult struct {
	TemplateID string `json:"template-id"`
	Info       struct {
		Name           string `json:"name"`
		Severity       string `json:"severity"`
		Remediation    string `json:"remediation"`
		Classification struct {
			CVE []string `json:"cve-id"`
		} `json:"classification"`
	} `json:"info"`
	Host      string `json:"host"`
	MatchedAt string `json:"matched-at"`
	Type      string `json:"type"`
}

func importNuclei(raw []byte, o Options) (Result, error) {
	c := newCollector(Nuclei, raw, o)
	sc := bufio.NewScanner(bytes.NewReader(raw))
	sc.Buffer(make([]byte, 0, 64<<10), 8<<20)
	line := 0
	for sc.Scan() {
		b := bytes.TrimSpace(sc.Bytes())
		line++
		if len(b) == 0 {
			continue
		}
		var r nucleiResult
		if err := json.Unmarshal(b, &r); err != nil || r.TemplateID == "" {
			return Result{}, fmt.Errorf("toolimport: line %d is not a Nuclei JSONL result", line)
		}
		host := hostOf(r.Host)
		if m := hostOf(r.MatchedAt); m != "" {
			host = m
		}
		if !o.Scope.AllowsHost(host) {
			c.r.OutOfScope++
			continue
		}
		var sev finding.Severity
		switch strings.ToLower(r.Info.Severity) {
		case "critical", "high":
			sev = finding.High
		case "medium":
			sev = finding.Medium
		case "low":
			sev = finding.Low
		default:
			sev = finding.Info
		}
		name := r.Info.Name
		if len(r.Info.Classification.CVE) > 0 {
			name = strings.Join(r.Info.Classification.CVE, " ") + " " + name
		}
		if err := c.add(Techniques[Nuclei], target("web", host), rule("NUCLEI", r.TemplateID), title(name),
			r.TemplateID+"\x00"+r.MatchedAt, sev, finding.Probable, fmt.Sprintf("/line/%d", line), r.TemplateID+"\x00"+r.MatchedAt, r.Info.Remediation); err != nil {
			return Result{}, err
		}
	}
	if err := sc.Err(); err != nil {
		return Result{}, fmt.Errorf("toolimport: %w", err)
	}
	return c.done(), nil
}
