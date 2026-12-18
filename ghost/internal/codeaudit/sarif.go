// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package codeaudit

import (
	"encoding/json"
	"errors"
	"strings"
)

var cweRe = rx(`CWE-[0-9]{1,5}`)

// ImportSARIF reads the results of a tool run by the client (SARIF 2.1.0).
func ImportSARIF(raw []byte) ([]Issue, error) {
	if len(raw) > 256<<20 {
		return nil, errors.New("codeaudit: SARIF file too large")
	}
	var doc struct {
		Version string `json:"version"`
		Runs    []struct {
			Tool struct {
				Driver struct {
					Name  string `json:"name"`
					Rules []struct {
						ID               string `json:"id"`
						ShortDescription struct {
							Text string `json:"text"`
						} `json:"shortDescription"`
						Properties struct {
							Tags     []string `json:"tags"`
							Security string   `json:"security-severity"`
						} `json:"properties"`
					} `json:"rules"`
				} `json:"driver"`
			} `json:"tool"`
			Results []struct {
				RuleID  string `json:"ruleId"`
				Level   string `json:"level"`
				Message struct {
					Text string `json:"text"`
				} `json:"message"`
				Locations []struct {
					Physical struct {
						Artifact struct {
							URI string `json:"uri"`
						} `json:"artifactLocation"`
						Region struct {
							StartLine int `json:"startLine"`
							Snippet   struct {
								Text string `json:"text"`
							} `json:"snippet"`
						} `json:"region"`
					} `json:"physicalLocation"`
				} `json:"locations"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, err
	}
	if !strings.HasPrefix(doc.Version, "2.1") {
		return nil, errors.New("codeaudit: SARIF version must be 2.1.0")
	}
	var out []Issue
	for _, run := range doc.Runs {
		tool := run.Tool.Driver.Name
		cwe := map[string]string{}
		sec := map[string]string{}
		for _, r := range run.Tool.Driver.Rules {
			sec[r.ID] = r.Properties.Security
			for _, t := range r.Properties.Tags {
				if m := cweRe.FindString(strings.ToUpper(t)); m != "" {
					cwe[r.ID] = m
				}
			}
		}
		for _, r := range run.Results {
			is := Issue{Rule: clip(r.RuleID, 120), Category: CatImported, CWE: cwe[r.RuleID], Severity: sarifSeverity(r.Level, sec[r.RuleID]),
				Title: clip(r.Message.Text, 300), Source: "sarif:" + clip(tool, 60), Fix: "Voir la recommandation de l'outil " + clip(tool, 60)}
			if len(r.Locations) > 0 {
				l := r.Locations[0].Physical
				is.File, is.Line, is.Snippet = clip(l.Artifact.URI, 400), l.Region.StartLine, maskSecrets(clip(strings.TrimSpace(l.Region.Snippet.Text), 200))
			}
			is.ID = issueID("SARIF-"+tool+"-"+r.RuleID, is.File, is.Snippet+is.Title)
			out = append(out, is)
		}
	}
	return out, nil
}

func sarifSeverity(level, security string) string {
	if security != "" {
		var s float64
		if json.Unmarshal([]byte(security), &s) == nil {
			switch {
			case s >= 9:
				return "critical"
			case s >= 7:
				return "high"
			case s >= 4:
				return "medium"
			}
			return "low"
		}
	}
	switch level {
	case "error":
		return "high"
	case "warning":
		return "medium"
	case "note":
		return "low"
	}
	return "info"
}
