// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package detect

import (
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/monitor"
)

// A Sigma rule of the public repository, as `yq -o=json` gives it.
const sigmaUserCreated = `{
  "title": "Local User Creation",
  "id": "66b6be3d-55d0-4f47-9855-d69df21740ea",
  "status": "test",
  "level": "low",
  "tags": ["attack.persistence", "attack.t1136.001"],
  "logsource": {"product": "windows", "service": "security"},
  "detection": {
    "selection": {"EventID": 4720},
    "filter": {"TargetUserName|endswith": "$"},
    "condition": "selection and not filter"
  }
}`

func TestSigmaTranslatesExactly(t *testing.T) {
	spec, err := FromSigma([]byte(sigmaUserCreated))
	if err != nil {
		t.Fatal(err)
	}
	if spec.ID != "sigma.66b6be3d-55d0-4f47-9855-d69df21740ea" || spec.Severity != "low" || spec.Type != TypeMatch ||
		!reflect.DeepEqual(spec.Attack, []string{"T1136.001"}) {
		t.Fatalf("%+v", spec)
	}
	want := Filter{
		Kinds: []monitor.Kind{monitor.KindConfig}, Actions: []string{"account.create"},
		Attrs: map[string][]string{"channel": {"Security"}, "event_id": {"4720"}},
	}
	if !reflect.DeepEqual(spec.Filter, want) {
		t.Fatalf("filter %+v", spec.Filter)
	}
	if spec.Except == nil || !reflect.DeepEqual(spec.Except.UserSuffixes, []string{"$"}) {
		t.Fatalf("except %+v", spec.Except)
	}
	// Behaviour on events: a person's account fires, a machine account
	// (ending in $) does not, another event does not.
	rs, err := (Settings{Rules: []RuleSpec{spec}}).Build()
	if err != nil {
		t.Fatal(err)
	}
	var r Rule
	for _, x := range rs.Rules {
		if x.ID == spec.ID {
			r = x
		}
	}
	ev := func(user, id string, action string) monitor.Event {
		return monitor.Event{Time: time.Unix(0, 0), Kind: monitor.KindConfig, Action: action, Outcome: monitor.OutcomeSuccess,
			User: user, Attrs: map[string]string{"event_id": id, "channel": "Security"}}
	}
	fires := func(e monitor.Event) bool { return r.Filter.Match(e) && (r.Except == nil || !r.Except.Match(e)) }
	if !fires(ev("alice", "4720", "account.create")) || fires(ev("pc01$", "4720", "account.create")) ||
		fires(ev("alice", "4728", "group.member.add")) {
		t.Fatal("behaviour differs from the Sigma rule")
	}
}

func TestSigmaRefusesWhatItCannotExpress(t *testing.T) {
	base := func(det string) string {
		return `{"title":"t","id":"66b6be3d-55d0-4f47-9855-d69df21740ea","level":"high",
		"logsource":{"product":"windows","service":"security"},"detection":` + det + `}`
	}
	for name, rule := range map[string]string{
		"contains":      base(`{"s":{"EventID":4688,"CommandLine|contains":"x"},"condition":"s"}`),
		"unknown field": base(`{"s":{"EventID":4688,"CommandLine":"x"},"condition":"s"}`),
		"wildcard":      base(`{"s":{"EventID":7045,"ServiceName":"ps*"},"condition":"s"}`),
		"or":            base(`{"a":{"EventID":4720},"b":{"EventID":4625},"condition":"a or b"}`),
		"one of":        base(`{"a":{"EventID":4720},"condition":"1 of a*"}`),
		"list of maps":  base(`{"s":[{"EventID":4720},{"EventID":4625}],"condition":"s"}`),
		"keywords":      base(`{"s":["mimikatz"],"condition":"s"}`),
		"unknown event": base(`{"s":{"EventID":4663},"condition":"s"}`),
		"target user":   base(`{"s":{"EventID":4728,"TargetUserName":"x"},"condition":"s"}`),
		"impossible":    base(`{"a":{"EventID":4720},"b":{"EventID":4625},"condition":"a and b"}`),
		"timeframe":     base(`{"s":{"EventID":4625},"timeframe":"5m","condition":"s"}`),
		"no id":         `{"title":"t","level":"high","logsource":{"product":"ghost"},"detection":{"s":{"action":"login"},"condition":"s"}}`,
		"log source":    `{"title":"t","id":"66b6be3d-55d0-4f47-9855-d69df21740ea","level":"high","logsource":{"product":"linux"},"detection":{"s":{"action":"login"},"condition":"s"}}`,
		"bad level":     strings.Replace(base(`{"s":{"EventID":4720},"condition":"s"}`), `"high"`, `"urgent"`, 1),
	} {
		if _, err := FromSigma([]byte(rule)); err == nil {
			t.Errorf("%s: accepted", name)
		} else if name != "no id" && !errors.Is(err, ErrSigmaUnsupported) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestSigmaGhostTaxonomy(t *testing.T) {
	spec, err := FromSigma([]byte(`{"title":"Failed admin login","id":"0d7b3a2e-1111-4222-8333-944455556666","level":"medium",
		"logsource":{"product":"ghost"},
		"detection":{"s":{"kind":"auth","action":"login","outcome":"failure","user":["admin","root"]},"condition":"s"}}`))
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(spec.Filter.Users, []string{"admin", "root"}) || spec.Filter.Attrs != nil {
		t.Fatalf("%+v", spec.Filter)
	}
}

// Whatever the input, FromSigma refuses it or returns a rule GHOST accepts.
func FuzzFromSigma(f *testing.F) {
	f.Add([]byte(sigmaUserCreated))
	f.Add([]byte(`{"title":"t","id":"0d7b3a2e-1111-4222-8333-944455556666","level":"low","logsource":{"product":"ghost"},"detection":{"s":{"action":"login","user|endswith":"$"},"condition":"s and not s"}}`))
	f.Fuzz(func(t *testing.T, raw []byte) {
		spec, err := FromSigma(raw)
		if err != nil {
			return
		}
		if _, err := (Settings{Rules: []RuleSpec{spec}}).Build(); err != nil {
			t.Fatalf("produced an invalid rule: %v", err)
		}
	})
}
