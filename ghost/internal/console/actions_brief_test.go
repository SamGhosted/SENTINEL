package console

import "testing"

func TestEveryActionHasABrief(t *testing.T) {
	for _, a := range Actions {
		if a.Brief == nil || a.Brief.Effect == "" || a.Brief.Risk == "" || a.Brief.Expect == "" {
			t.Errorf("action %s has no complete brief", a.ID)
		}
	}
}
