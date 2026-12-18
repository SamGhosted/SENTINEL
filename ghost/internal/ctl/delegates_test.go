// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package ctl

import (
	"runtime"
	"strings"
	"testing"
)

// The web console acts for the people it authenticated, and only for the
// subjects world.json lists for it; local users stay bound to themselves.
func TestConsoleDelegateSubjects(t *testing.T) {
	s := &Server{
		localSubjects: map[uint32]string{1001: "alice"},
		delegates:     map[uint32]map[string]bool{1003: {"sam@labo.local": true, "lea@labo.local": true}},
	}
	cases := []struct {
		uid      uint32
		declared string
		want     string
		err      string
	}{
		{1003, "sam@labo.local", "sam@labo.local", ""},
		{1003, "lea@labo.local", "lea@labo.local", ""},
		{1003, "alice", "", "not allowed"}, // a console cannot borrow a local user
		{1003, "client-approver", "", "not allowed"},
		{1003, "", "", ""},           // a service call: no subject, so no right
		{1001, "alice", "alice", ""}, // local user unchanged
		{1001, "sam@labo.local", "", "does not match"},
		{1002, "sam@labo.local", "", "not registered"},
	}
	for _, c := range cases {
		got, err := s.subjectFor(c.uid, c.declared)
		if c.err != "" {
			if err == nil || !strings.Contains(err.Error(), c.err) {
				t.Errorf("uid %d as %q: want error %q, got %q, %v", c.uid, c.declared, c.err, got, err)
			}
			continue
		}
		if err != nil || got != c.want {
			t.Errorf("uid %d as %q: got %q, %v; want %q", c.uid, c.declared, got, err, c.want)
		}
	}
}

func TestConsoleDelegatesWorldChecks(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("local_users is Linux only")
	}
	gid := uint32(1500)
	base := func() World {
		return World{LocalUsers: []WorldLocalUser{{UID: 1001, Subject: "alice"}}, SocketGroupID: &gid}
	}
	ok := base()
	ok.ConsoleDelegates = []WorldConsoleDelegate{{UID: 1003, Subjects: []string{"sam@labo.local"}}}
	if err := ok.check(); err != nil {
		t.Fatalf("valid delegate refused: %v", err)
	}
	bad := map[string]World{}
	w := World{ConsoleDelegates: []WorldConsoleDelegate{{UID: 1003, Subjects: []string{"sam"}}}}
	bad["without local_users"] = w
	w = base()
	w.ConsoleDelegates = []WorldConsoleDelegate{{UID: 1001, Subjects: []string{"sam"}}}
	bad["uid of a local user"] = w
	w = base()
	w.ConsoleDelegates = []WorldConsoleDelegate{{UID: 1003}}
	bad["no subject"] = w
	w = base()
	w.ConsoleDelegates = []WorldConsoleDelegate{{UID: 1003, Subjects: []string{"sam", "sam"}}}
	bad["repeated subject"] = w
	for name, w := range bad {
		if err := w.check(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
