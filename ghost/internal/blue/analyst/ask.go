// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package analyst

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/detect"
	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/monitor"
	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/store"
)

// Investigation copilot (B21): questions in plain language on an incident
// (its alerts and their events). Every statement cites the events or the
// rules it rests on; a statement without a citation is not given. The
// copilot reads and proposes, never acts: a query it proposes is shown,
// not run, and a response it mentions goes through GHOST RESPONSE.

// Citation points at what supports a statement.
type Citation struct {
	Event uint64 `json:"event,omitempty"`
	Rule  string `json:"rule,omitempty"`
}

// Statement is one sentence of an answer.
type Statement struct {
	Text  string     `json:"text"`
	Cites []Citation `json:"cites"`
}

// Answer is the copilot's answer to one question.
type Answer struct {
	Question   string        `json:"question"`
	Intent     string        `json:"intent"`
	Statements []Statement   `json:"statements"`
	Queries    []store.Query `json:"proposed_queries,omitempty"` // shown, never run by the copilot
	Dropped    int           `json:"dropped_without_proof"`      // statements withheld for lack of a citation
	Note       string        `json:"note"`
}

// Scope is what a question is asked about: alerts of one organization and
// the events of their evidence.
type Scope struct {
	Org    string
	Alerts []detect.Alert
	Events []monitor.Event
}

var intents = []struct {
	name  string
	words []string
}{
	{"timeline", []string{"chronolog", "quand", "timeline", "when", "ordre", "déroul"}},
	{"accounts", []string{"compte", "utilisateur", "qui ", "account", "user", "who"}},
	{"sources", []string{"adresse", "d'où", "ip", "source", "origine", "where from"}},
	{"hosts", []string{"machine", "hôte", "poste", "serveur", "host", "computer"}},
	{"techniques", []string{"technique", "att&ck", "attack", "tactique", "mitre"}},
	{"queries", []string{"requête", "cherch", "chasse", "query", "hunt", "search"}},
	{"summary", []string{"résum", "que s'est-il", "quoi", "summary", "what happened"}},
}

func intentOf(q string) string {
	l := strings.ToLower(q)
	for _, in := range intents {
		for _, w := range in.words {
			if strings.Contains(l, w) {
				return in.name
			}
		}
	}
	return "summary"
}

// Ask answers q on s. Events or alerts of another organization are ignored.
func Ask(q string, s Scope) Answer {
	ans := Answer{Question: clean(q, 300), Intent: intentOf(q), Statements: []Statement{},
		Note: "Réponse construite à partir des alertes et évènements cités ; aucune action n'est exécutée. Une réponse sur un équipement passe par GHOST RESPONSE et une approbation humaine."}
	var evs []monitor.Event
	for _, e := range s.Events {
		if e.Org == s.Org {
			evs = append(evs, e)
		}
	}
	var als []detect.Alert
	for _, a := range s.Alerts {
		if a.Org == s.Org {
			als = append(als, a)
		}
	}
	sort.Slice(evs, func(i, j int) bool { return evs[i].Received.Before(evs[j].Received) })
	sort.Slice(als, func(i, j int) bool { return als[i].FirstSeen.Before(als[j].FirstSeen) })
	var out []Statement
	add := func(st Statement) { out = append(out, st) }
	ruleCite := func(a detect.Alert) []Citation {
		c := []Citation{{Rule: a.Rule}}
		for _, q := range a.Evidence {
			if len(c) > 3 {
				break
			}
			c = append(c, Citation{Event: q})
		}
		return c
	}
	switch ans.Intent {
	case "timeline":
		for _, a := range als {
			add(Statement{Text: fmt.Sprintf("%s → %s : %s (%d évènement(s))", a.FirstSeen.UTC().Format(time.RFC3339), a.LastSeen.UTC().Format("15:04:05"),
				clean(a.Title, 160), a.Count), Cites: ruleCite(a)})
		}
	case "accounts", "sources", "hosts":
		by := map[string][]uint64{}
		for _, e := range evs {
			var v string
			switch ans.Intent {
			case "accounts":
				v = e.User
			case "sources":
				if e.SrcIP.IsValid() {
					v = e.SrcIP.String()
				}
			default:
				if e.Kind != monitor.KindNetwork {
					v = e.Host
				}
			}
			if v != "" {
				by[clean(v, maxQuote)] = append(by[clean(v, maxQuote)], e.Seq)
			}
		}
		keys := make([]string, 0, len(by))
		for k := range by {
			keys = append(keys, k)
		}
		sort.Slice(keys, func(i, j int) bool {
			return len(by[keys[i]]) > len(by[keys[j]]) || (len(by[keys[i]]) == len(by[keys[j]]) && keys[i] < keys[j])
		})
		label := map[string]string{"accounts": "Compte", "sources": "Adresse source", "hosts": "Machine"}[ans.Intent]
		for _, k := range keys {
			seqs := by[k]
			c := []Citation{}
			for i, q := range seqs {
				if i == 3 {
					break
				}
				c = append(c, Citation{Event: q})
			}
			add(Statement{Text: fmt.Sprintf("%s « %s » : %d évènement(s) de l'incident", label, k, len(seqs)), Cites: c})
		}
	case "techniques":
		for _, a := range als {
			if len(a.Attack) > 0 {
				add(Statement{Text: fmt.Sprintf("La règle %s illustre %s", a.Rule, strings.Join(a.Attack, ", ")), Cites: []Citation{{Rule: a.Rule}}})
			}
		}
	case "queries":
		seen := map[string]bool{}
		for _, e := range evs {
			if e.User != "" && !seen["u"+e.User] {
				seen["u"+e.User] = true
				ans.Queries = append(ans.Queries, store.Query{Org: s.Org, User: e.User, Limit: 1000})
				add(Statement{Text: "Proposition : toute l'activité du compte « " + clean(e.User, maxQuote) + " » sur la période", Cites: []Citation{{Event: e.Seq}}})
			}
			if e.SrcIP.IsValid() && !seen["s"+e.SrcIP.String()] {
				seen["s"+e.SrcIP.String()] = true
				ans.Queries = append(ans.Queries, store.Query{Org: s.Org, SrcIP: e.SrcIP.String(), Limit: 1000})
				add(Statement{Text: "Proposition : tout ce qui vient de " + e.SrcIP.String(), Cites: []Citation{{Event: e.Seq}}})
			}
			if len(ans.Queries) >= 6 {
				break
			}
		}
	default: // summary
		if len(als) > 0 {
			first, last := als[0].FirstSeen, als[0].LastSeen
			for _, a := range als {
				if a.LastSeen.After(last) {
					last = a.LastSeen
				}
			}
			add(Statement{Text: fmt.Sprintf("%d alerte(s) entre %s et %s", len(als), first.UTC().Format(time.RFC3339), last.UTC().Format(time.RFC3339)), Cites: ruleCite(als[0])})
			for _, a := range als {
				add(Statement{Text: clean(a.Title, 160), Cites: ruleCite(a)})
			}
		}
	}
	// Keep only what is proven: every cited event must be one of the scope.
	known := map[uint64]bool{}
	for _, e := range evs {
		known[e.Seq] = true
	}
	rules := map[string]bool{}
	for _, a := range als {
		rules[a.Rule] = true
		for _, q := range a.Evidence {
			known[q] = known[q] || len(evs) == 0
		}
	}
	for _, st := range out {
		ok := len(st.Cites) > 0
		for _, c := range st.Cites {
			ok = ok && ((c.Event != 0 && known[c.Event]) || (c.Rule != "" && rules[c.Rule]))
		}
		if ok {
			ans.Statements = append(ans.Statements, st)
		} else {
			ans.Dropped++
		}
	}
	if len(ans.Statements) == 0 {
		ans.Statements = append(ans.Statements, Statement{Text: "Rien dans les preuves de l'incident ne permet de répondre à cette question.", Cites: []Citation{}})
	}
	return ans
}
