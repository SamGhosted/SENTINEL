// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package console

import (
	"encoding/json"
	"errors"
	"net/http/httptest"
	"strings"
	"testing"
)

// C12: ghostd's refusal of an incomplete request reaches the person in
// their language, naming the engine and the parameter.
func TestIncompleteRequestRefusalIsTranslated(t *testing.T) {
	for _, tc := range []struct {
		err, lang, want string
	}{
		{"active: paths is required", "fr", "Demande incomplète : un paramètre obligatoire manque : « paths » (moteur active)"},
		{"ctl: submit: remediate: rollback_plan is required for PUT", "en", "Incomplete request: a required parameter is missing : « rollback_plan » (engine remediate, PUT)"},
		{"detectcheck: techniques is required", "de", "Unvollständige Anfrage: ein Pflichtparameter fehlt : « techniques » (Modul detectcheck)"},
	} {
		rec := httptest.NewRecorder()
		w := &langWriter{ResponseWriter: rec, lang: tc.lang}
		if !failRefusal(w, daemonRefusal(errors.New(tc.err))) {
			t.Fatalf("%q not recognized", tc.err)
		}
		var out map[string]string
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		if rec.Code != 400 || out["error"] != tc.want || out["detail"] != tc.err {
			t.Fatalf("%d %v", rec.Code, out)
		}
	}
	for _, other := range []string{"mandate rate budget exhausted", "x: paths is required and more text", "active: Paths is required"} {
		if failRefusal(httptest.NewRecorder(), daemonRefusal(errors.New(other))) {
			t.Fatalf("%q taken for an incomplete request", other)
		}
	}
	if !strings.Contains(daemonRefusal(errors.New("active: paths is required")).Error(), "active: paths is required") {
		t.Fatal("the original message must stay available")
	}
}
