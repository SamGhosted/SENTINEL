// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package detect

import (
	"testing"

	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/monitor"
)

// The shop back-office rules match what the GHOST Monitor extensions write.
func TestCMSRulesMatchExtensionEvents(t *testing.T) {
	byID := map[string]Rule{}
	for _, r := range Builtin() {
		byID[r.ID] = r
	}
	admin := monitor.Event{Kind: monitor.KindConfig, Action: "account.privileged-group-add", Host: "boutique.example",
		Attrs: map[string]string{"edr_detection": "wordpress-new-administrator"}}
	if !byID["web.cms-admin-created.host"].Filter.Match(admin) {
		t.Fatal("new WordPress administrator not matched")
	}
	admin.Attrs = map[string]string{}
	if byID["web.cms-admin-created.host"].Filter.Match(admin) {
		t.Fatal("matched without the extension's detection")
	}
	plugin := monitor.Event{Kind: monitor.KindConfig, Action: "plugin.activate", Host: "boutique.example"}
	if !byID["web.cms-extension-installed.host"].Filter.Match(plugin) {
		t.Fatal("plugin activation not matched")
	}
	script := monitor.Event{Kind: monitor.KindSystem, Action: "http.script", Attrs: map[string]string{"domain": "skimmer.example"}}
	if !byID["web.page-new-script-domain.host"].Filter.Match(script) {
		t.Fatal("page script event not matched")
	}
}
