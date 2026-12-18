// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package main

import (
	"bytes"
	"context"
	"strings"
	"testing"
)

func TestBlueSigmaConvertsOffline(t *testing.T) {
	rule := `{"title":"Local User Creation","id":"66b6be3d-55d0-4f47-9855-d69df21740ea","level":"low",
	"logsource":{"product":"windows","service":"security"},
	"detection":{"selection":{"EventID":4720},"condition":"selection"}}`
	var out, errs bytes.Buffer
	if code := cmdBlue(context.Background(), []string{"sigma", "-in", "-"}, strings.NewReader(rule), &out, &errs); code != exitOK {
		t.Fatalf("exit %d: %s", code, errs.String())
	}
	if !strings.Contains(out.String(), `"id": "sigma.66b6be3d-55d0-4f47-9855-d69df21740ea"`) || !strings.Contains(out.String(), `"account.create"`) {
		t.Fatal(out.String())
	}
	out.Reset()
	errs.Reset()
	bad := strings.Replace(rule, `"EventID":4720`, `"CommandLine|contains":"x"`, 1)
	if code := cmdBlue(context.Background(), []string{"sigma", "-in", "-"}, strings.NewReader(bad), &out, &errs); code == exitOK ||
		!strings.Contains(errs.String(), "not translatable exactly") {
		t.Fatalf("exit %d: %s", code, errs.String())
	}
}
