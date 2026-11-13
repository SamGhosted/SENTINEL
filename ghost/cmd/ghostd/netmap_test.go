package main

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"
)

func TestNetmapUsage(t *testing.T) {
	d := t.TempDir()
	base := []string{"netmap", "-sock", filepath.Join(d, "none.sock"), "-data", d}
	for name, extra := range map[string][]string{
		"missing flags": {},
		"no mandate":    {"-range", "192.0.2.0/28", "-as", "alice"},
		"bad format":    {"-range", "192.0.2.0/28", "-mandate", "m", "-as", "a", "-format", "x"},
	} {
		var out, errb bytes.Buffer
		if code := run(append(append([]string(nil), base...), extra...), &out, &errb); code != exitUsage {
			t.Errorf("%s: exit %d", name, code)
		}
	}
}

// Without a running core nothing can be submitted: the command fails and
// produces no map (fail closed), and an oversized range is refused before any
// request.
func TestNetmapFailsClosed(t *testing.T) {
	d := t.TempDir()
	sock := filepath.Join(d, "none.sock")
	var out, errb bytes.Buffer
	args := []string{"netmap", "-sock", sock, "-data", d, "-mandate", "m", "-as", "a", "-range", "192.0.2.0/28"}
	if code := run(args, &out, &errb); code == exitOK || out.Len() != 0 {
		t.Errorf("no core: exit %d, output %q", code, out.String())
	}
	out.Reset()
	errb.Reset()
	args = []string{"netmap", "-sock", sock, "-data", d, "-mandate", "m", "-as", "a", "-range", "10.0.0.0/8"}
	if code := run(args, &out, &errb); code == exitOK || !strings.Contains(errb.String(), "larger than") {
		t.Errorf("oversized range: exit %d, %q", code, errb.String())
	}
	if code := run(append(args[:len(args)-1:len(args)-1], "192.0.2.0/28", "-ports", "x"), &out, &errb); code == exitOK {
		t.Error("bad ports accepted")
	}
}
