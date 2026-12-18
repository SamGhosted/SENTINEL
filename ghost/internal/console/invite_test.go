package console

import (
	"strings"
	"testing"
	"time"

	"github.com/pquerna/otp/totp"
)

func TestFirstAccessLink(t *testing.T) {
	a := &Accounts{path: t.TempDir() + "/users.json"}
	now := time.Now()
	tok, err := a.Invite("sam", RoleAdmin, false, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.Check("sam", "", "", now); err == nil {
		t.Fatal("a pending account must not sign in")
	}
	if _, _, err := a.InviteInfo(tok+"x", now); err == nil {
		t.Fatal("wrong token accepted")
	}
	if _, _, err := a.InviteInfo(tok, now.Add(InviteValidity+time.Minute)); err == nil {
		t.Fatal("expired link accepted")
	}
	u, uri, err := a.InviteInfo(tok, now)
	if err != nil || u.Name != "sam" || !strings.HasPrefix(uri, "otpauth://totp/GHOST:sam?") {
		t.Fatalf("%v %q %v", u, uri, err)
	}
	code, _ := totp.GenerateCode(u.TOTP, now)
	for _, pw := range []string{"court", "mon-nom-est-sam-oui"} {
		if _, err := a.Accept(tok, pw, code, now); err == nil {
			t.Errorf("weak password %q accepted", pw)
		}
	}
	if _, err := a.Accept(tok, "une phrase de passe solide", "000000", now); err == nil {
		t.Fatal("wrong code accepted")
	}
	if _, err := a.Accept(tok, "une phrase de passe solide", code, now); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Check("sam", "une phrase de passe solide", code, now); err != nil {
		t.Fatalf("sign in after first access: %v", err)
	}
	if _, _, err := a.InviteInfo(tok, now); err == nil {
		t.Fatal("a used link must stop working")
	}
	// Reset: a new link, the old password stops working.
	tok2, err := a.Invite("sam", "", true, now)
	if err != nil || tok2 == tok {
		t.Fatal(err)
	}
	if _, err := a.Check("sam", "une phrase de passe solide", code, now); err == nil {
		t.Fatal("old password still works after a reset")
	}
	if _, err := a.Invite("nobody", "", true, now); err == nil {
		t.Fatal("reset of an unknown account")
	}
}
