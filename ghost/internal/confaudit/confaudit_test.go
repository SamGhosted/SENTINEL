package confaudit

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/SamGhosted/SENTINEL/ghost/internal/finding"
)

func byID(r Report) map[string]Result {
	m := map[string]Result{}
	for _, x := range r.Results {
		m[x.ID] = x
	}
	return m
}

// Missing data is never a pass: every check of every platform must say
// unknown (or not applicable) on an empty export.
func TestEmptyExportIsNeverPass(t *testing.T) {
	for _, p := range []string{"linux", "ad", "windows", "aws", "azure"} {
		raw := []byte(`{"format":"ghost.confcollect.v1","platform":"` + p + `","host":"h","data":{}}`)
		r, err := Audit(raw)
		if err != nil {
			t.Fatal(p, err)
		}
		if len(r.Results) == 0 {
			t.Fatalf("%s: no checks", p)
		}
		for _, x := range r.Results {
			if x.Status == Pass || x.Status == Fail {
				t.Errorf("%s %s: %s on empty data", p, x.ID, x.Status)
			}
		}
	}
}

func TestCatalogueComplete(t *testing.T) {
	seen := map[string]bool{}
	for _, c := range Checks("") {
		if seen[c.ID] {
			t.Errorf("duplicate %s", c.ID)
		}
		seen[c.ID] = true
		if c.Eval == nil || c.TitleFR == "" || c.Risk == "" || c.Remediation == "" || len(c.Refs) == 0 {
			t.Errorf("%s incomplete", c.ID)
		}
		for _, r := range c.Refs {
			if strings.Contains(r, "?") {
				t.Errorf("%s: unresolved reference %q", c.ID, r)
			}
		}
	}
}

func TestLinuxFixture(t *testing.T) {
	raw := []byte(`{"format":"ghost.confcollect.v1","platform":"linux","host":"srv","collected_at":"2026-11-20T10:00:00Z","data":{
	 "sshd":{"permitrootlogin":"yes","passwordauthentication":"no"},
	 "sysctl":{"kernel.randomize_va_space":2,"net.ipv4.ip_forward":"1"},
	 "firewall":{"active":true}}}`)
	r, err := Audit(raw)
	if err != nil {
		t.Fatal(err)
	}
	m := byID(r)
	want := map[string]Status{"LNX-SSH-ROOT": Fail, "LNX-SSH-PASSWORD": Pass, "LNX-ASLR": Pass, "LNX-IP-FORWARD": Fail, "LNX-FIREWALL": Pass, "LNX-AUDITD": Unknown}
	for id, st := range want {
		if m[id].Status != st {
			t.Errorf("%s = %s (%s), want %s", id, m[id].Status, m[id].Observed, st)
		}
	}
	if r.Score <= 0 || r.Score >= 100 || len(r.ExportSHA) != 64 {
		t.Errorf("score %d sha %q", r.Score, r.ExportSHA)
	}
	fs, err := Findings(r)
	if err != nil || len(fs) != r.Counts[Fail] {
		t.Fatalf("findings %d vs %d: %v", len(fs), r.Counts[Fail], err)
	}
}

func TestFixtures(t *testing.T) {
	cases := map[string]map[string]Status{
		"windows.json": {"WIN-UPDATES": Fail, "WIN-FIREWALL": Fail, "WIN-DEFENDER": Pass, "WIN-BITLOCKER": Fail, "WIN-RDP-NLA": Pass, "WIN-LSA-PROTECTION": Fail},
		"aws.json":     {"AWS-ROOT-MFA": Fail, "AWS-ROOT-KEYS": Pass, "AWS-USERS-MFA": Fail, "AWS-PASSWORD-POLICY": Fail, "AWS-SG-ADMIN-OPEN": Fail, "AWS-GUARDDUTY": Pass},
	}
	for file, want := range cases {
		raw, err := os.ReadFile("testdata/" + file)
		if err != nil {
			t.Fatal(err)
		}
		r, err := Audit(raw)
		if err != nil {
			t.Fatal(file, err)
		}
		m := byID(r)
		for id, st := range want {
			x, ok := m[id]
			if !ok {
				t.Errorf("%s: no check %s", file, id)
				continue
			}
			if x.Status != st {
				t.Errorf("%s %s = %s (%s), want %s", file, id, x.Status, x.Observed, st)
			}
		}
	}
}

func TestRejects(t *testing.T) {
	for _, raw := range []string{``, `{}`, `{"format":"x","platform":"linux","host":"h","data":{}}`,
		`{"format":"ghost.confcollect.v1","platform":"mainframe","host":"h","data":{}}`,
		`{"format":"ghost.confcollect.v1","platform":"linux","host":"","data":{}}`} {
		if _, err := Audit([]byte(raw)); err == nil {
			t.Errorf("accepted %q", raw)
		}
	}
}

func TestDottedKeys(t *testing.T) {
	var m map[string]any
	_ = json.Unmarshal([]byte(`{"sysctl":{"kernel.randomize_va_space":2},"a":{"b":{"c":"x"}}}`), &m)
	d := Data(m)
	if v, ok := d.Num("sysctl.kernel.randomize_va_space"); !ok || v != 2 {
		t.Error("dotted key", v, ok)
	}
	if s, _ := d.Str("a.b.c"); s != "x" {
		t.Error("nested", s)
	}
}

func TestTitlesAreValidFindingTitles(t *testing.T) {
	for _, c := range Checks("") {
		_, err := finding.New(finding.Draft{Engine: Engine, Technique: Technique, Target: "linux:h", Rule: c.ID, Title: c.Title,
			Severity: finding.Low, Confidence: finding.Confirmed, Key: "k",
			EvidenceOf: finding.Evidence{Ref: finding.Ref(strings.Repeat("a", 64), "/x"), SHA256: strings.Repeat("a", 64)}, ObservedAt: "2026-11-20T10:00:00Z"})
		if err != nil {
			t.Errorf("%s %q: %v", c.ID, c.Title, err)
		}
	}
}

func TestWindowsLifecycle(t *testing.T) {
	ex := func(build, pt int, edition, at string) Status {
		raw := []byte(fmt.Sprintf(`{"format":"ghost.confcollect.v1","platform":"windows","host":"h","collected_at":%q,"data":{"os":{"build":%d,"product_type":%d,"edition":%q}}}`, at, build, pt, edition))
		r, err := Audit(raw)
		if err != nil {
			t.Fatal(err)
		}
		return byID(r)["WIN-OS-SUPPORTED"].Status
	}
	if ex(19045, 1, "Windows 10 Pro", "2026-11-20T00:00:00Z") != Fail {
		t.Error("Windows 10 after October 2025")
	}
	if ex(19045, 1, "Windows 10 Pro", "2025-01-20T00:00:00Z") != Pass {
		t.Error("Windows 10 before its end")
	}
	if ex(26100, 1, "Windows 11 Enterprise", "2026-11-20T00:00:00Z") != Pass {
		t.Error("Enterprise has 12 more months")
	}
	if ex(9600, 3, "Windows Server 2012 R2", "2026-11-20T00:00:00Z") != Fail || ex(20348, 3, "Windows Server 2022", "2026-11-20T00:00:00Z") != Pass {
		t.Error("server")
	}
	if ex(30000, 1, "future", "2026-11-20T00:00:00Z") != Unknown {
		t.Error("unknown build must stay unknown")
	}
}
