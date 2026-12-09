package corpus

import (
	"context"
	"testing"

	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/detect"
)

func TestCorpusOnBuiltinRules(t *testing.T) {
	rs, err := detect.Settings{}.Build()
	if err != nil {
		t.Fatal(err)
	}
	rep, err := Replay(context.Background(), rs, Scenarios())
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range rep.Scenarios {
		if len(s.Missed) > 0 {
			t.Errorf("%s missed %v", s.ID, s.Missed)
		}
	}
	for _, m := range rep.Rules {
		if m.FalsePositives > 0 {
			t.Errorf("%s: %d false positives", m.Rule, m.FalsePositives)
		}
		if m.Expected > 0 && m.LatencyP95 == "" {
			t.Errorf("%s: no latency", m.Rule)
		}
	}
	t.Log("\n" + rep.Text())
}
