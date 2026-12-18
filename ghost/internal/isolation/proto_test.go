// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

//go:build unix

package isolation

import (
	"encoding/binary"
	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"
)

func pair(t *testing.T) (a, b *channel) {
	t.Helper()
	p, c, err := socketPair()
	if err != nil {
		t.Fatal(err)
	}
	a, err = newChannel(p)
	if err != nil {
		t.Fatal(err)
	}
	b, err = newChannel(c)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { a.close(); b.close() })
	return a, b
}

func TestFrameRoundTripWithDescriptor(t *testing.T) {
	a, b := pair(t)
	f, err := os.Open("/dev/null")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := a.send(tDialed, 7, nil, f); err != nil {
		t.Fatal(err)
	}
	got, files, err := b.recv(true)
	if err != nil || got.T != tDialed || got.ID != 7 || len(files) != 1 {
		t.Fatalf("%+v %v %v", got, files, err)
	}
	files[0].Close()
}

func TestUnexpectedDescriptorRefused(t *testing.T) {
	a, b := pair(t)
	f, _ := os.Open("/dev/null")
	defer f.Close()
	if err := a.send(tDialed, 1, nil, f); err != nil {
		t.Fatal(err)
	}
	if _, _, err := b.recv(false); err == nil {
		t.Fatal("a descriptor was accepted where none is allowed")
	}
}

func raw(t *testing.T, c *channel, b []byte) {
	t.Helper()
	go func() { // may exceed the socket buffer: the reader drains it
		_, _ = c.c.Write(b)
		c.close() // a truncated frame must not hang the reader
	}()
}

func TestMalformedFramesRefused(t *testing.T) {
	huge := make([]byte, 4)
	binary.BigEndian.PutUint32(huge, maxFrame+1)
	zero := make([]byte, 4)
	frameOf := func(s string) []byte {
		b := make([]byte, 4+len(s))
		binary.BigEndian.PutUint32(b, uint32(len(s)))
		copy(b[4:], s)
		return b
	}
	for name, data := range map[string][]byte{
		"too large":       huge,
		"empty":           zero,
		"not json":        frameOf("hello"),
		"unknown field":   frameOf(`{"t":"open","x":1}`),
		"trailing data":   frameOf(`{"t":"open"} {"t":"open"}`),
		"wrong type":      frameOf(`{"t":5}`),
		"big small frame": frameOf(`{"t":"open","b":"` + strings.Repeat("a", maxSmall) + `"}`),
	} {
		a, b := pair(t)
		raw(t, a, data)
		if _, _, err := b.recv(false); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestStrictBodies(t *testing.T) {
	var d dialBody
	if err := decode(frame{T: tDial, Body: []byte(`{"network":"tcp","address":"1.2.3.4:5","extra":true}`)}, &d); err == nil {
		t.Fatal("unknown body field accepted")
	}
	if err := decode(frame{T: tDial, Body: []byte(`{"network":"tcp"} x`)}, &d); err == nil {
		t.Fatal("trailing body data accepted")
	}
}

func TestTokenViewHasNoSignature(t *testing.T) {
	v := viewOf(fullToken())
	tok := v.token()
	if len(tok.Signature) != 0 || tok.KeyID != "" {
		t.Fatalf("%+v", tok)
	}
}

func FuzzRecv(f *testing.F) {
	f.Add([]byte{0, 0, 0, 5, 'h', 'e', 'l', 'l', 'o'})
	f.Add([]byte{0, 0, 0, 12, '{', '"', 't', '"', ':', '"', 'o', 'p', 'e', 'n', '"', '}'})
	f.Fuzz(func(t *testing.T, data []byte) {
		p, c, err := socketPair()
		if err != nil {
			t.Skip(err)
		}
		a, _ := newChannel(p)
		b, _ := newChannel(c)
		defer b.close()
		_, _ = a.c.Write(data)
		a.close()
		if _, files, err := b.recv(false); err == nil {
			for _, f := range files {
				f.Close()
			}
		}
	})
}

func fullToken() (t model.ExecutionToken) {
	t.Signature = []byte("sig")
	t.KeyID = "k"
	t.Addresses = []string{"192.0.2.2"}
	return
}

// A peer that attaches descriptors to a frame where none is allowed is
// refused at the first one, before the frame is complete: it cannot pile up
// descriptors in the reader (one per read, up to the frame's size) and
// exhaust the parent's descriptor table.
func TestDescriptorFloodRefusedAtOnce(t *testing.T) {
	a, b := pair(t)
	f, _ := os.Open("/dev/null")
	defer f.Close()
	hdr := make([]byte, 4)
	binary.BigEndian.PutUint32(hdr, 1000)
	if _, _, err := a.c.WriteMsgUnix(hdr, syscall.UnixRights(int(f.Fd())), nil); err != nil {
		t.Fatal(err)
	}
	// The rest of the frame never comes: the reader must not wait for it.
	done := make(chan error, 1)
	go func() { _, _, err := b.recv(false); done <- err }()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("accepted")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("the reader kept reading after an unexpected descriptor")
	}
}

// Where one descriptor is allowed, a second one is refused.
func TestSecondDescriptorRefused(t *testing.T) {
	a, b := pair(t)
	f, _ := os.Open("/dev/null")
	defer f.Close()
	payload := []byte(`{"t":"dialed","id":1}`)
	buf := make([]byte, 4+len(payload))
	binary.BigEndian.PutUint32(buf, uint32(len(payload)))
	copy(buf[4:], payload)
	if _, _, err := a.c.WriteMsgUnix(buf[:4], syscall.UnixRights(int(f.Fd())), nil); err != nil {
		t.Fatal(err)
	}
	if _, _, err := a.c.WriteMsgUnix(buf[4:], syscall.UnixRights(int(f.Fd())), nil); err != nil {
		t.Fatal(err)
	}
	if _, files, err := b.recv(true); err == nil {
		closeAllFiles(files)
		t.Fatal("two descriptors accepted")
	}
}

func closeAllFiles(fs []*os.File) {
	for _, f := range fs {
		_ = f.Close()
	}
}

// Bodies from the peer are decoded strictly whatever they hold: no panic,
// and an accepted dial body never carries more than the two fields.
func FuzzDecodeBodies(f *testing.F) {
	f.Add([]byte(`{"network":"tcp","address":"192.0.2.2:443"}`))
	f.Add([]byte(`{"summary":"s","evidence":"AAEC","error":""}`))
	f.Add([]byte(`{"proto":1,"interfaces":["lo"]}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		var d dialBody
		var r resultBody
		var h helloBody
		var fb failedBody
		_ = decode(frame{T: tDial, Body: b}, &d)
		_ = decode(frame{T: tResult, Body: b}, &r)
		_ = decode(frame{T: tHello, Body: b}, &h)
		_ = decode(frame{T: tFailed, Body: b}, &fb)
	})
}
