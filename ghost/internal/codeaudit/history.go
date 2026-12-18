// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package codeaudit

import (
	"bufio"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"strings"
)

// History reads the lines added in a Git repository's history.
type History interface {
	// Added calls fn for every line added by a commit.
	Added(ctx context.Context, repo string, fn func(commit, file, line string)) error
}

// GitCLI reads the history with the git program (a declared external
// program, read only). The repository's own configuration cannot run a
// command: hooks, external diff, text conversion, pager and fsmonitor are
// disabled, and the system and user configurations are not read.
type GitCLI struct {
	Path string // git program; "git" when empty
}

// MaxHistoryLines bounds the history read.
const MaxHistoryLines = 20_000_000

func (g GitCLI) Added(ctx context.Context, repo string, fn func(commit, file, line string)) error {
	prog := g.Path
	if prog == "" {
		prog = "git"
	}
	if st, err := os.Stat(repo + "/.git"); err != nil || !st.IsDir() {
		return errors.New("codeaudit: not a Git working tree (no .git directory)")
	}
	// #nosec G204 -- fixed arguments; the repository path is passed with -C
	cmd := exec.CommandContext(ctx, prog, "-C", repo,
		"-c", "core.hooksPath=/dev/null", "-c", "core.fsmonitor=false", "-c", "diff.external=", "-c", "core.pager=cat",
		"-c", "safe.directory="+repo, "--no-pager",
		"log", "--all", "-p", "--no-ext-diff", "--no-textconv", "--no-color", "--format=commit %H", "--unified=0")
	cmd.Env = append(os.Environ(), "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null", "GIT_TERMINAL_PROMPT=0")
	out, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	perr := parseLog(out, fn)
	if err := cmd.Wait(); err != nil {
		return err
	}
	return perr
}

func parseLog(r io.Reader, fn func(commit, file, line string)) error {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	commit, file := "", ""
	n := 0
	for sc.Scan() {
		n++
		if n > MaxHistoryLines {
			return errors.New("codeaudit: history too long")
		}
		ln := sc.Text()
		switch {
		case strings.HasPrefix(ln, "commit ") && len(ln) >= 47:
			commit = ln[7:]
		case strings.HasPrefix(ln, "+++ "):
			file = strings.TrimPrefix(strings.TrimPrefix(ln[4:], "b/"), "/dev/null")
		case strings.HasPrefix(ln, "+") && file != "":
			fn(commit, file, ln[1:])
		}
	}
	return sc.Err()
}

// historySecrets reports the secrets added at any point of the history,
// including those removed since.
func historySecrets(ctx context.Context, h History, repo string, current map[string]bool) ([]Issue, error) {
	var out []Issue
	seen := map[string]bool{}
	err := h.Added(ctx, repo, func(commit, file, line string) {
		for _, is := range findSecrets(file, []byte(line), "history:"+short(commit)) {
			key := is.Rule + "\x00" + file + "\x00" + strings.TrimSpace(line)
			if seen[key] || current[issueID(is.Rule, file, line)] {
				continue
			}
			seen[key] = true
			is.Line = 0
			is.Title += " (historique Git, commit " + short(commit) + ")"
			out = append(out, is)
		}
	})
	return out, err
}

func short(c string) string {
	if len(c) > 12 {
		return c[:12]
	}
	return c
}
