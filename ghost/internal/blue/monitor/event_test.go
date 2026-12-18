// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package monitor

import (
	"crypto/sha256"
	"net/netip"
	"reflect"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

var lim = Limits{}.WithDefaults()

func TestDecodeValidRecord(t *testing.T) {
	raw := []byte(`{"id":"evt-1","time":"2026-11-05T09:59:58.5+01:00","kind":"network","action":"conn.open",` +
		`"outcome":"success","host":"WEB-1.Example.Test.","user":"alice","process":"sshd",` +
		`"src_ip":"::ffff:198.51.100.7","src_port":51515,"dst_ip":"192.0.2.10","dst_port":22,` +
		`"message":"hello","attrs":{"tty":"pts/0"}}`)
	ev, err := Decode(raw, t0, lim)
	if err != nil {
		t.Fatal(err)
	}
	want := Event{
		SourceEventID: "evt-1", Received: t0, Time: time.Date(2026, 11, 5, 8, 59, 58, 5e8, time.UTC),
		Kind: KindNetwork, Action: "conn.open", Outcome: OutcomeSuccess, Host: "web-1.example.test",
		User: "alice", Process: "sshd", SrcIP: netip.MustParseAddr("198.51.100.7"), SrcPort: 51515,
		DstIP: netip.MustParseAddr("192.0.2.10"), DstPort: 22, Message: "hello",
		Attrs: map[string]string{"tty": "pts/0"}, Digest: sha256.Sum256(raw),
	}
	if ev.Attrs["tty"] != "pts/0" || len(ev.Attrs) != 1 {
		t.Fatalf("attrs: %v", ev.Attrs)
	}
	ev.Attrs, want.Attrs = nil, nil
	if !reflect.DeepEqual(ev, want) {
		t.Fatalf("got  %+v\nwant %+v", ev, want)
	}
}

func TestDecodeDefaultsOutcome(t *testing.T) {
	ev, err := Decode([]byte(`{"time":"2026-11-05T10:00:00Z","kind":"system","action":"boot","host":"192.0.2.1"}`), t0, lim)
	if err != nil || ev.Outcome != OutcomeUnknown || ev.Host != "192.0.2.1" {
		t.Fatalf("%+v %v", ev, err)
	}
}

func TestDecodeRefusesHostileRecords(t *testing.T) {
	ok := `"time":"2026-11-05T10:00:00Z","kind":"auth","action":"login","host":"web-1.example.test"`
	cases := []struct {
		name string
		raw  string
		want Reason
	}{
		{"too large", `{` + ok + `,"message":"` + strings.Repeat("a", DefaultMaxRecordBytes) + `"}`, ReasonTooLarge},
		{"invalid utf-8", "{" + ok + ",\"user\":\"\xff\"}", ReasonInvalidUTF8},
		{"not an object", `[1,2]`, ReasonMalformed},
		{"empty", ``, ReasonMalformed},
		{"trailing data", `{` + ok + `} {}`, ReasonMalformed},
		{"unknown field", `{` + ok + `,"severity":"high"}`, ReasonMalformed},
		{"wrong type", `{` + ok + `,"dst_port":"22"}`, ReasonMalformed},
		{"fractional port", `{` + ok + `,"dst_port":22.5}`, ReasonMalformed},
		{"attrs not object", `{` + ok + `,"attrs":["a"]}`, ReasonMalformed},
		{"attr value not string", `{` + ok + `,"attrs":{"a":1}}`, ReasonMalformed},
		{"duplicate key", `{` + ok + `,"host":"other.example.test"}`, ReasonDuplicateKey},
		{"duplicate attr", `{` + ok + `,"attrs":{"a":"1","a":"2"}}`, ReasonDuplicateKey},
		{"bad id", `{` + ok + `,"id":"has space"}`, ReasonBadID},
		{"long id", `{` + ok + `,"id":"` + strings.Repeat("x", 129) + `"}`, ReasonBadID},
		{"missing time", `{"kind":"auth","action":"login","host":"h.example.test"}`, ReasonBadTime},
		{"bad time", `{"time":"yesterday","kind":"auth","action":"login","host":"h.example.test"}`, ReasonBadTime},
		{"too old", `{"time":"2026-11-04T09:59:59Z","kind":"auth","action":"login","host":"h.example.test"}`, ReasonTimeRange},
		{"future", `{"time":"2026-11-05T10:05:01Z","kind":"auth","action":"login","host":"h.example.test"}`, ReasonTimeRange},
		{"bad kind", `{"time":"2026-11-05T10:00:00Z","kind":"AUTH","action":"login","host":"h.example.test"}`, ReasonBadKind},
		{"missing kind", `{"time":"2026-11-05T10:00:00Z","action":"login","host":"h.example.test"}`, ReasonBadKind},
		{"bad action", `{"time":"2026-11-05T10:00:00Z","kind":"auth","action":"Login;rm","host":"h.example.test"}`, ReasonBadAction},
		{"bad outcome", `{` + ok + `,"outcome":"maybe"}`, ReasonBadOutcome},
		{"missing host", `{"time":"2026-11-05T10:00:00Z","kind":"auth","action":"login"}`, ReasonBadHost},
		{"host range", `{"time":"2026-11-05T10:00:00Z","kind":"auth","action":"login","host":"192.0.2.0/24"}`, ReasonBadHost},
		{"host zone", `{"time":"2026-11-05T10:00:00Z","kind":"auth","action":"login","host":"fe80::1%eth0"}`, ReasonBadHost},
		{"host space", `{"time":"2026-11-05T10:00:00Z","kind":"auth","action":"login","host":"a b.example.test"}`, ReasonBadHost},
		{"host unicode", `{"time":"2026-11-05T10:00:00Z","kind":"auth","action":"login","host":"wéb.example.test"}`, ReasonBadHost},
		{"escape in user", `{` + ok + `,"user":"\u001b[31mroot"}`, ReasonBadText},
		{"bidi in process", `{` + ok + `,"process":"abc\u202edcba"}`, ReasonBadText},
		{"newline in attr", `{` + ok + `,"attrs":{"k":"a\nb"}}`, ReasonBadText},
		{"long user", `{` + ok + `,"user":"` + strings.Repeat("u", 257) + `"}`, ReasonFieldTooLong},
		{"bad address", `{` + ok + `,"src_ip":"198.51.100.300"}`, ReasonBadAddress},
		{"zoned address", `{` + ok + `,"dst_ip":"fe80::1%eth0"}`, ReasonBadAddress},
		{"port zero", `{` + ok + `,"dst_port":0}`, ReasonBadPort},
		{"port too big", `{` + ok + `,"src_port":65536}`, ReasonBadPort},
		{"bad attr key", `{` + ok + `,"attrs":{"Bad Key":"v"}}`, ReasonBadAttrKey},
	}
	many := make([]string, 33)
	for i := range many {
		many[i] = `"k` + strings.Repeat("x", i) + `":"v"`
	}
	cases = append(cases, struct {
		name string
		raw  string
		want Reason
	}{"too many attrs", `{` + ok + `,"attrs":{` + strings.Join(many, ",") + `}}`, ReasonTooManyAttrs})

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := Decode([]byte(c.raw), t0, lim)
			if got := ReasonOf(err); got != c.want {
				t.Fatalf("reason %q, want %q (err %v)", got, c.want, err)
			}
		})
	}
}

func TestDecodeTimeBoundsAreInclusive(t *testing.T) {
	for _, ts := range []string{"2026-11-04T10:00:00Z", "2026-11-05T10:05:00Z"} {
		if _, err := Decode([]byte(`{"time":"`+ts+`","kind":"auth","action":"x","host":"h.example.test"}`), t0, lim); err != nil {
			t.Fatalf("%s: %v", ts, err)
		}
	}
}

func TestDecodeCleansMessage(t *testing.T) {
	ev, err := Decode([]byte(`{"time":"2026-11-05T10:00:00Z","kind":"auth","action":"x","host":"h.example.test",`+
		`"message":"a\u001b[2Jb\u202ec\td\u0085e"}`), t0, lim)
	if err != nil {
		t.Fatal(err)
	}
	if ev.Message != "a�[2Jb�c�d�e" || ev.Truncated {
		t.Fatalf("%q", ev.Message)
	}
}

func TestDecodeTruncatesMessageOnRuneBoundary(t *testing.T) {
	l := Limits{MaxMessage: 5}.WithDefaults()
	ev, err := Decode([]byte(`{"time":"2026-11-05T10:00:00Z","kind":"auth","action":"x","host":"h.example.test","message":"abcé€"}`), t0, l)
	if err != nil {
		t.Fatal(err)
	}
	if ev.Message != "abcé" || !ev.Truncated || !utf8.ValidString(ev.Message) {
		t.Fatalf("%q %v", ev.Message, ev.Truncated)
	}
}

func TestLimitsValidate(t *testing.T) {
	if err := (Limits{}).Validate(); err != nil {
		t.Fatal(err)
	}
	for _, l := range []Limits{
		{MaxRecordBytes: -1}, {MaxRecordBytes: MaxRecordBytesCeiling + 1}, {MaxField: 5000}, {MaxMessage: 1 << 20},
		{MaxAttrs: 300}, {MaxAge: MaxAgeCeiling + time.Second}, {MaxFuture: 2 * time.Hour}, {MaxAge: -time.Second},
	} {
		if l.Validate() == nil {
			t.Fatalf("accepted %+v", l)
		}
	}
}
