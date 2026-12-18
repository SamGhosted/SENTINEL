// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package apicu

import (
	"fmt"
	"net"
	"strconv"
	"strings"

	coreruleset "github.com/corazawaf/coraza-coreruleset/v4"
	"github.com/corazawaf/coraza/v3"
	"github.com/corazawaf/coraza/v3/types"
)

// WAFConfig is layer 4's policy.
type WAFConfig struct {
	// Paranoia 1 (default) to 4: higher catches more, with more false positives.
	Paranoia int `json:"paranoia"`
	// AnomalyThreshold: CRS inbound anomaly score that blocks (default 5).
	AnomalyThreshold int `json:"anomaly_threshold"`
	// VirtualPatches are SecLang rules sent by GHOST for weaknesses found on
	// this very site (by the Red Team or the vulnerability watch), applied
	// until the real fix. IDs must be in 9_000_000–9_099_999.
	VirtualPatches []string `json:"virtual_patches"`
	// Exclusions are SecLang rule exclusions for confirmed false positives.
	Exclusions []string `json:"exclusions"`
}

// WAF is layer 4: OWASP Core Rule Set on the Coraza engine, both integrated
// in GHOST (source vendored, rules embedded in the binary).
type WAF struct {
	waf coraza.WAF
}

// NewWAF compiles the rules. A rule that does not compile refuses the
// whole policy: the agent keeps its previous one.
func NewWAF(c WAFConfig) (*WAF, error) {
	if c.Paranoia < 1 || c.Paranoia > 4 {
		c.Paranoia = 1
	}
	if c.AnomalyThreshold <= 0 {
		c.AnomalyThreshold = 5
	}
	for _, v := range c.VirtualPatches {
		if err := checkPatchIDs(v); err != nil {
			return nil, err
		}
	}
	var d strings.Builder
	d.WriteString("Include @coraza.conf-recommended\n")
	d.WriteString("SecRuleEngine On\n")
	d.WriteString("SecRequestBodyAccess On\n")
	d.WriteString("SecResponseBodyAccess Off\n") // responses: layer 7
	d.WriteString("SecRequestBodyLimit 1048576\nSecRequestBodyInMemoryLimit 1048576\nSecRequestBodyLimitAction Reject\n")
	d.WriteString("Include @crs-setup.conf.example\n")
	fmt.Fprintf(&d, "SecAction \"id:900000,phase:1,pass,t:none,nolog,setvar:tx.blocking_paranoia_level=%d\"\n", c.Paranoia)
	fmt.Fprintf(&d, "SecAction \"id:900110,phase:1,pass,t:none,nolog,setvar:tx.inbound_anomaly_score_threshold=%d,setvar:tx.outbound_anomaly_score_threshold=4\"\n", c.AnomalyThreshold)
	for _, v := range c.VirtualPatches {
		d.WriteString(v + "\n")
	}
	// Runtime exclusions (ctl:...) must run before the CRS rules they lift,
	// some of which fire in phase 1; configure-time ones (SecRuleRemove...,
	// SecRuleUpdate...) must come after the rules they change.
	for _, e := range c.Exclusions {
		if strings.Contains(strings.ToLower(e), "ctl:") {
			d.WriteString(e + "\n")
		}
	}
	d.WriteString("Include @owasp_crs/*.conf\n")
	for _, e := range c.Exclusions {
		if !strings.Contains(strings.ToLower(e), "ctl:") {
			d.WriteString(e + "\n")
		}
	}
	w, err := coraza.NewWAF(coraza.NewWAFConfig().WithRootFS(coreruleset.FS).WithDirectives(d.String()))
	if err != nil {
		return nil, fmt.Errorf("apicu: WAF rules: %w", err)
	}
	return &WAF{waf: w}, nil
}

// checkPatchIDs keeps virtual patches in their own ID range, so a policy can
// never replace or disable a CRS rule by reusing its ID.
func checkPatchIDs(rule string) error {
	i := strings.Index(rule, "id:")
	if i < 0 {
		return fmt.Errorf("apicu: virtual patch without id")
	}
	j := i + 3
	for j < len(rule) && rule[j] >= '0' && rule[j] <= '9' {
		j++
	}
	id, err := strconv.Atoi(rule[i+3 : j])
	if err != nil || id < 9000000 || id > 9099999 {
		return fmt.Errorf("apicu: virtual patch id must be 9000000-9099999, got %q", rule[i+3:j])
	}
	low := strings.ToLower(rule)
	for _, bad := range []string{"secruleremove", "ctl:ruleengine", "ctl:ruleremove", "secruleengine", "ctl:requestbodyaccess"} {
		if strings.Contains(low, bad) {
			return fmt.Errorf("apicu: a virtual patch may only add a rule, not %s", bad)
		}
	}
	return nil
}

func (*WAF) Level() int   { return 4 }
func (*WAF) Name() string { return "waf" }

func interruption(it *types.Interruption, tx types.Transaction) Decision {
	// The blocking rule is often the anomaly threshold (949110): the
	// analyst needs the rules that raised the score.
	var why []string
	for _, mr := range tx.MatchedRules() {
		id := mr.Rule().ID()
		// Keep detections (910000-948999) and GHOST virtual patches; skip the
		// CRS set-up (9000xx-90xxxx) and scoring rules (949xxx, 959xxx, 98xxxx).
		detection := (id >= 910000 && id < 949000) || (id >= 950000 && id < 959000) || (id >= 9000000 && id < 9100000)
		if id == it.RuleID || mr.Message() == "" || !detection {
			continue
		}
		if len(why) < 4 {
			why = append(why, fmt.Sprintf("%d %s", id, mr.Message()))
		}
	}
	reason := "rule " + strconv.Itoa(it.RuleID) + " (" + it.Action + ")"
	if len(why) > 0 {
		reason = strings.Join(why, " ; ")
	}
	d := Deny(fmt.Sprintf("CRS-%d", it.RuleID), reason)
	if it.Status >= 400 {
		d.Status = it.Status
	}
	return d
}

func (w *WAF) Inspect(x *Exchange) Decision {
	tx := w.waf.NewTransaction()
	defer func() {
		tx.ProcessLogging()
		_ = tx.Close()
	}()
	r := x.Req
	_, port, _ := net.SplitHostPort(r.RemoteAddr)
	p, _ := strconv.Atoi(port)
	tx.ProcessConnection(x.Client.String(), p, "", 0)
	proto := r.Proto
	if proto == "" {
		proto = "HTTP/1.1"
	}
	tx.ProcessURI(r.URL.RequestURI(), r.Method, proto)
	for k, vs := range r.Header {
		for _, v := range vs {
			tx.AddRequestHeader(k, v)
		}
	}
	if r.Host != "" {
		tx.AddRequestHeader("Host", r.Host)
		tx.SetServerName(r.Host)
	}
	if it := tx.ProcessRequestHeaders(); it != nil {
		return interruption(it, tx)
	}
	if len(x.Body) > 0 {
		if it, _, err := tx.WriteRequestBody(x.Body); err != nil {
			return Deny("WAF-BODY", err.Error())
		} else if it != nil {
			return interruption(it, tx)
		}
	}
	it, err := tx.ProcessRequestBody()
	if err != nil {
		return Deny("WAF-BODY", err.Error())
	}
	if it != nil {
		return interruption(it, tx)
	}
	return Ok()
}
