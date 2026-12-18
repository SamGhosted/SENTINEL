// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

// Command gen turns the IEEE oui.csv into the embedded oui.tsv.gz.
package main

import (
	"compress/gzip"
	"flag"
	"fmt"
	"log"
	"os"
	"sort"

	"github.com/SamGhosted/SENTINEL/ghost/internal/oui"
)

func main() {
	in := flag.String("in", "oui.csv", "IEEE CSV")
	out := flag.String("out", "oui.tsv.gz", "output")
	flag.Parse()
	f, err := os.Open(*in) // #nosec G304 -- developer-provided file
	if err != nil {
		log.Fatal(err)
	}
	t, err := oui.Load(f)
	if err != nil {
		log.Fatal(err)
	}
	keys := make([]string, 0, len(t))
	for k := range t {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	w, err := os.Create(*out) // #nosec G304 -- developer-provided file
	if err != nil {
		log.Fatal(err)
	}
	zw, _ := gzip.NewWriterLevel(w, gzip.BestCompression)
	for _, k := range keys {
		fmt.Fprintf(zw, "%s\t%s\n", k, t[k])
	}
	if err := zw.Close(); err != nil {
		log.Fatal(err)
	}
	if err := w.Close(); err != nil {
		log.Fatal(err)
	}
}
