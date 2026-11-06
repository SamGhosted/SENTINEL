//go:build unix

package isolation

import (
	"encoding/binary"
	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
	"os"
	"strings"
	"testing"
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
