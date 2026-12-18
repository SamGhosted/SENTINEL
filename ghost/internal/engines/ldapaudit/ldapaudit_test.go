// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package ldapaudit

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/egress"
	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
	"github.com/SamGhosted/SENTINEL/ghost/internal/orchestrator"
)

func TestBERRoundTrip(t *testing.T) {
	msg := seq(encInt(tagInteger, 2), octet(tagOctetString, "hello"), encInt(tagEnumerated, 49))
	elems, err := children(mustInner(t, msg))
	if err != nil || len(elems) != 3 {
		t.Fatalf("children: %v (%d)", err, len(elems))
	}
	if n, ok := asInt(elems[0].content); !ok || n != 2 {
		t.Errorf("int = %d,%v", n, ok)
	}
	if string(elems[1].content) != "hello" {
		t.Errorf("octet = %q", elems[1].content)
	}
	if n, ok := asInt(elems[2].content); !ok || n != 49 {
		t.Errorf("enum = %d,%v", n, ok)
	}
}

// mustInner strips the outer SEQUENCE and returns its content.
func mustInner(t *testing.T, msg []byte) []byte {
	t.Helper()
	e, rest, err := parseTLV(msg)
	if err != nil || len(rest) != 0 || e.tag != tagSequence {
		t.Fatalf("parseTLV outer: %v", err)
	}
	return e.content
}

// --- a fake LDAP directory ------------------------------------------------

type dirConfig struct {
	bindCode int      // 0 = anonymous bind accepted
	versions []string // supportedLDAPVersion
	startTLS bool     // advertise the StartTLS extension
	naming   []string // namingContexts
	garbage  bool     // answer with non-LDAP bytes
}

func serveDirectory(t *testing.T, cfg dirConfig) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go handleDir(c, cfg)
		}
	}()
	return ln.Addr().String()
}

func handleDir(c net.Conn, cfg dirConfig) {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	if cfg.garbage {
		_, _ = c.Write([]byte("not-ldap\x00\x01\x02"))
		return
	}
	if _, err := readMessage(c); err != nil { // bind request
		return
	}
	_, _ = c.Write(bindResp(1, cfg.bindCode))
	if _, err := readMessage(c); err != nil { // search request
		return
	}
	if cfg.bindCode != 0 {
		// A directory that discloses nothing to an anonymous connection:
		// SearchResultDone with no entry.
		_, _ = c.Write(searchDone(2))
		return
	}
	var attrs [][]byte
	if len(cfg.versions) > 0 {
		attrs = append(attrs, partialAttr("supportedLDAPVersion", cfg.versions...))
	}
	exts := []string{"1.2.3.4"}
	if cfg.startTLS {
		exts = append(exts, startTLSOID)
	}
	attrs = append(attrs, partialAttr("supportedExtension", exts...))
	attrs = append(attrs, partialAttr("supportedSASLMechanisms", "PLAIN", "EXTERNAL"))
	if len(cfg.naming) > 0 {
		attrs = append(attrs, partialAttr("namingContexts", cfg.naming...))
	}
	_, _ = c.Write(searchEntry(2, attrs...))
	_, _ = c.Write(searchDone(2))
}

func bindResp(id, code int) []byte {
	body := concat(encInt(tagEnumerated, code), octet(tagOctetString, ""), octet(tagOctetString, ""))
	return seq(encInt(tagInteger, id), tlv(appBindResponse, body))
}

func partialAttr(name string, vals ...string) []byte {
	var set []byte
	for _, v := range vals {
		set = append(set, octet(tagOctetString, v)...)
	}
	return seq(octet(tagOctetString, name), tlv(0x31, set)) // SET OF
}

func searchEntry(id int, attrs ...[]byte) []byte {
	var al []byte
	for _, a := range attrs {
		al = append(al, a...)
	}
	body := concat(octet(tagOctetString, ""), tlv(tagSequence, al))
	return seq(encInt(tagInteger, id), tlv(appSearchResultEntry, body))
}

func searchDone(id int) []byte {
	body := concat(encInt(tagEnumerated, 0), octet(tagOctetString, ""), octet(tagOctetString, ""))
	return seq(encInt(tagInteger, id), tlv(appSearchResultDone, body))
}

// --- egress bypass for the test (connects straight to the fake server) ----

type directDialer struct{}

func (directDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	return (&net.Dialer{}).DialContext(ctx, network, address)
}
func (directDialer) Close() {}

type directOpener struct{}

func (directOpener) OpenDialer(context.Context, model.ExecutionToken) (egress.Dialer, error) {
	return directDialer{}, nil
}

func runEngine(t *testing.T, addr string) []byte {
	t.Helper()
	host, portStr, _ := net.SplitHostPort(addr)
	var port int
	_, _ = fmtSscan(portStr, &port)
	eng := New(Config{Egress: directOpener{}})
	reqs, err := eng.Plan(context.Background(), orchestrator.Objective{
		MandateID: "m", RequestedBy: "alice", Targets: []string{host}, Params: map[string]string{"run_id": "t"},
	})
	if err != nil || len(reqs) != 1 {
		t.Fatalf("plan: %v", err)
	}
	req := reqs[0]
	tok := model.ExecutionToken{
		RequestID: req.ID, RequestDigest: req.Digest(), MandateID: "m",
		Addresses: []string{host}, Ports: []int{port}, Protocols: []string{"tcp"},
		MaxRate: 10, ExpiresAt: time.Now().Add(time.Minute),
	}
	res, err := eng.Execute(context.Background(), tok, req)
	if err != nil {
		t.Fatalf("execute: %v", err)
	}
	return res.Evidence
}

func TestWeakDirectoryIsFlagged(t *testing.T) {
	addr := serveDirectory(t, dirConfig{bindCode: 0, versions: []string{"2", "3"}, startTLS: false, naming: []string{"dc=example,dc=com"}})
	ev := runEngine(t, addr)
	rules := findingRules(t, ev)
	for _, want := range []string{RuleAnonymousRead, RuleNoTransportTLS, RuleLegacyVersion} {
		if !rules[want] {
			t.Errorf("expected finding %s; got %v", want, rules)
		}
	}
}

func TestHealthyDirectoryHasNoFinding(t *testing.T) {
	// Anonymous bind refused (49 invalidCredentials), StartTLS advertised,
	// only LDAPv3: nothing to flag.
	addr := serveDirectory(t, dirConfig{bindCode: 49, startTLS: true, versions: []string{"3"}})
	ev := runEngine(t, addr)
	if rules := findingRules(t, ev); len(rules) != 0 {
		t.Errorf("expected no finding, got %v", rules)
	}
}

func TestNonLDAPServiceIsNotIdentified(t *testing.T) {
	addr := serveDirectory(t, dirConfig{garbage: true})
	ev := runEngine(t, addr)
	if rules := findingRules(t, ev); len(rules) != 0 {
		t.Errorf("a non-LDAP service must yield no finding, got %v", rules)
	}
}

func findingRules(t *testing.T, evidence []byte) map[string]bool {
	t.Helper()
	b, err := Findings(evidence)
	if err != nil {
		t.Fatalf("findings: %v", err)
	}
	if !b.Complete {
		t.Error("batch not complete")
	}
	out := map[string]bool{}
	for _, f := range b.Findings {
		out[f.Rule] = true
	}
	return out
}

// fmtSscan avoids importing fmt only for Sscan in the test.
func fmtSscan(s string, p *int) (int, error) {
	n := 0
	for _, c := range s {
		if c < '0' || c > '9' {
			break
		}
		n = n*10 + int(c-'0')
	}
	*p = n
	return 1, nil
}
