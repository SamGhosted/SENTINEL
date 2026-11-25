package main

import "testing"

func TestCheckToken(t *testing.T) {
	for tok, ok := range map[string]bool{"abc.DEF_123-x": true, "": false, "abé": false, "a\tb": false} {
		if (checkToken(tok) == nil) != ok {
			t.Errorf("%q: want ok=%v", tok, ok)
		}
	}
}
