// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package codeaudit

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestB30Workflows(t *testing.T) {
	dir := t.TempDir()
	wf := filepath.Join(dir, ".github", "workflows")
	_ = os.MkdirAll(wf, 0o755)
	bad := `on:
  pull_request_target:
jobs:
  build:
    permissions: write-all
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{ github.event.pull_request.head.sha }}
      - uses: ./local-action
      - uses: docker://alpine:3.20
      - run: deploy
        env:
          AWS_SECRET_ACCESS_KEY: ${{ secrets.AWS_SECRET_ACCESS_KEY }}
          TOKEN: ${{ secrets.DEPLOY_TOKEN }}
  call:
    uses: org/repo/.github/workflows/x.yml@main
    secrets: inherit
`
	good := `on: push
permissions:
  contents: read
  id-token: write
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2
      - uses: aws-actions/configure-aws-credentials@e3dd6a429d7300a6a4c196c26e071d42e0343502 # v4
`
	_ = os.WriteFile(filepath.Join(wf, "bad.yml"), []byte(bad), 0o600)
	_ = os.WriteFile(filepath.Join(wf, "good.yml"), []byte(good), 0o600)
	r, err := Run(context.Background(), dir, "lab", Options{}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]map[string]int{}
	for _, is := range r.Issues {
		b := filepath.Base(is.File)
		if got[b] == nil {
			got[b] = map[string]int{}
		}
		got[b][is.Rule]++
	}
	want := map[string]int{"CI-WRITE-ALL": 1, "CI-CLOUD-STATIC-KEY": 1, "CI-UNPINNED-ACTION": 2, "CI-SECRETS-INHERIT": 1, "CI-NO-PERMISSIONS": 1, "CI-PR-TARGET-CHECKOUT": 1}
	for rule, n := range want {
		if got["bad.yml"][rule] != n {
			t.Errorf("bad.yml %s: %d, want %d (%v)", rule, got["bad.yml"][rule], n, got["bad.yml"])
		}
	}
	for rule := range got["good.yml"] {
		if len(rule) > 3 && rule[:3] == "CI-" {
			t.Errorf("good.yml flagged %s", rule)
		}
	}
	if len(r.CI) != 2 {
		t.Fatalf("%+v", r.CI)
	}
	for _, id := range r.CI {
		switch filepath.Base(id.File) {
		case "bad.yml":
			if len(id.Secrets) != 2 || id.OIDC {
				t.Fatalf("%+v", id)
			}
		case "good.yml":
			if !id.OIDC || len(id.Secrets) != 0 || len(id.Write) != 0 {
				t.Fatalf("%+v", id)
			}
		}
	}
}
