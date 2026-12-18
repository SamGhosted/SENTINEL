// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package confaudit

import (
	"fmt"
	"strings"
	"time"
)

// End of security updates by Windows build (Microsoft lifecycle policy).
// Workstation dates are those of the Home and Pro editions; Enterprise and
// Education get 12 more months for the releases that have them. Extended
// Security Updates (paid) are not counted: they must be declared.
var winWorkstationEnd = map[int]string{
	7601:  "2020-01-14", // Windows 7 SP1
	9600:  "2023-01-10", // Windows 8.1
	19044: "2023-06-13", // Windows 10 21H2
	19045: "2025-10-14", // Windows 10 22H2
	22000: "2023-10-10", // Windows 11 21H2
	22621: "2024-10-08", // Windows 11 22H2
	22631: "2025-11-11", // Windows 11 23H2
	26100: "2026-10-13", // Windows 11 24H2
	26200: "2027-10-12", // Windows 11 25H2
}

var winServerEnd = map[int]string{
	7601:  "2020-01-14", // Server 2008 R2
	9200:  "2023-10-10", // Server 2012
	9600:  "2023-10-10", // Server 2012 R2
	14393: "2027-01-12", // Server 2016
	17763: "2029-01-09", // Server 2019
	20348: "2031-10-14", // Server 2022
	26100: "2034-10-10", // Server 2025
}

// osSupported evaluates WIN-OS-SUPPORTED: data os.build, os.edition,
// os.product_type (1 workstation, 2 domain controller, 3 server), os.esu
// (declared paid extended updates) and the collection date.
func osSupported(d Data) (Status, string) {
	build, ok := d.Num("os.build")
	if !ok {
		return Unknown, "os.build not collected"
	}
	at, err := time.Parse(time.RFC3339, func() string { s, _ := d.Str("_meta.collected_at"); return s }())
	if err != nil {
		return Unknown, "collection date unknown"
	}
	pt, _ := d.Num("os.product_type")
	edition, _ := d.Str("os.edition")
	table := winWorkstationEnd
	if pt == 2 || pt == 3 {
		table = winServerEnd
	}
	b := int(build)
	end, known := table[b]
	if !known {
		if (pt == 1 && b < 19044) || (pt != 1 && b < 9200) {
			return Fail, fmt.Sprintf("build %d : version hors support depuis longtemps", b)
		}
		return Unknown, fmt.Sprintf("build %d not in GHOST's lifecycle table: check Microsoft's lifecycle page", b)
	}
	t, _ := time.Parse("2006-01-02", end)
	e := strings.ToLower(edition)
	if pt == 1 && b >= 22000 && (strings.Contains(e, "enterprise") || strings.Contains(e, "education")) {
		t = t.AddDate(1, 0, 0)
	}
	if esu, _ := d.Bool("os.esu"); esu {
		return Pass, fmt.Sprintf("build %d out of standard support since %s, extended security updates declared", b, t.Format("2006-01-02"))
	}
	if at.After(t) {
		return Fail, fmt.Sprintf("build %d (%s) : correctifs de sécurité arrêtés le %s", b, edition, t.Format("2006-01-02"))
	}
	return Pass, fmt.Sprintf("build %d supported until %s", b, t.Format("2006-01-02"))
}
