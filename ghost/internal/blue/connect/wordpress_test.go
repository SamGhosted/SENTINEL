// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package connect

import (
	"bufio"
	"encoding/json"
	"os"
	"testing"
	"time"
)

// The events written by the GHOST Monitor WordPress plugin (captured by
// ghost/integrations/wordpress/test/harness.php) are read by the edr format.
func TestWordPressPluginEvents(t *testing.T) {
	f, err := os.Open("testdata/wordpress.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	var actions []string
	for sc.Scan() {
		out, ok := adaptEDR(sc.Bytes(), Context{Now: time.Now()})
		if !ok {
			t.Fatalf("not read: %s", sc.Text())
		}
		var e v1
		_ = json.Unmarshal(out, &e)
		if e.Host != "boutique.example" || e.SrcIP != "203.0.113.9" {
			t.Fatalf("%+v", e)
		}
		actions = append(actions, e.Kind+"/"+e.Action+"/"+e.Outcome+"/"+e.Attrs["edr_detection"])
	}
	want := []string{"auth/login/failure/", "auth/admin.login/success/", "config/account.privileged-group-add/success/wordpress-new-administrator", "config/plugin.activate/success/"}
	if len(actions) != len(want) {
		t.Fatalf("%v", actions)
	}
	for i := range want {
		if actions[i] != want[i] {
			t.Errorf("%d: %s, want %s", i, actions[i], want[i])
		}
	}
}
