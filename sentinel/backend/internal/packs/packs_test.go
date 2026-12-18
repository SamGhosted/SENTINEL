// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package packs

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"

	"github.com/SamGhosted/SENTINEL/sentinel/backend/internal/store"
	"github.com/SamGhosted/SENTINEL/sentinel/backend/internal/wire"
)

func TestBuildSignPublish(t *testing.T) {
	dir := t.TempDir()
	_ = os.MkdirAll(filepath.Join(dir, "maps"), 0o755)
	_ = os.WriteFile(filepath.Join(dir, "core.json"), []byte(`{"country":"FR"}`), 0o644)
	big := make([]byte, Chunk*2+5)
	for i := range big {
		big[i] = byte(i * 7)
	}
	_ = os.WriteFile(filepath.Join(dir, "maps", "r.pmtiles"), big, 0o644)
	m, chunks, err := Build(dir, "FR", 1, 1000)
	if err != nil {
		t.Fatal(err)
	}
	if len(m.Files) != 2 || m.Files[1].Path != "maps/r.pmtiles" || len(m.Files[1].Chunks) != 3 {
		t.Fatalf("%+v", m)
	}
	pub, key, _ := ed25519.GenerateKey(nil)
	cert := append([]byte("SPC1"), make([]byte, 10)...)
	signed, err := Sign(m, cert, key)
	if err != nil {
		t.Fatal(err)
	}
	// Verify the layout like a phone would.
	n := int(binary.BigEndian.Uint16(signed[4:6]))
	i := 6 + n
	ml := int(binary.BigEndian.Uint32(signed[i : i+4]))
	body := signed[i+4 : i+4+ml]
	cs := sha256.Sum256(signed[6 : 6+n])
	if !wire.Verify(pub, wire.LabelPackManifest, append(cs[:], body...), signed[i+4+ml:]) {
		t.Fatal("manifest signature")
	}
	s := store.NewMemory()
	if err := Publish(context.Background(), s, m, signed, chunks); err != nil {
		t.Fatal(err)
	}
	if err := Publish(context.Background(), s, m, signed, chunks); err == nil {
		t.Fatal("same version published twice")
	}
}

func TestPaths(t *testing.T) {
	for _, ok := range []string{"core.json", "maps/fr.pmtiles"} {
		if !ValidPath(ok) {
			t.Error(ok)
		}
	}
	for _, bad := range []string{"", "/x", "../x", "a//b", "a/./b", "é"} {
		if ValidPath(bad) {
			t.Error(bad)
		}
	}
}
