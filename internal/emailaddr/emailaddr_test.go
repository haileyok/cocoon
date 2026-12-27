package emailaddr

import (
	"strings"
	"testing"
)

// The answers are @hapi/address 5.1.1's.
func TestValid(t *testing.T) {
	for _, email := range []string{
		"a@b.co", "Alice.Example+tag@mail.example.com", "a!#$%&'*+-/=?^_`{|}~b@x.y",
		"a@xn--80ak6aa92e.com", "a@1.example", "a@b.c-d", "a@b--c.example",
		"jos\u00e9@example.com", "a@b\u00fccher.example", "a@\uff42.example", "a@b\u3002example",
		strings.Repeat("a", 64) + "@example.com",
		"a@" + strings.Repeat("b", 63) + ".example",
	} {
		if !Valid(email) {
			t.Errorf("%q is refused", email)
		}
	}
	for _, email := range []string{
		"", "a", "@", "a@", "@b.co", "a@b", "a@b@c.co", "a..b@c.co", ".a@c.co", "a.@c.co",
		"a b@c.co", "a\r\nBcc: x@c.co", "\"a b\"@c.co", "a,b@c.co", "<a@c.co>", "a@[127.0.0.1]",
		"a@127.0.0.1", "a@b.1", "a@b.c_d", "a@_b.co", "a@-b.co", "a@b-.co", "a@b.co.", "a@b..co",
		"a@b.co:25", "a@b.co/x", "a@b%41.co", "a@b\u00fc_.example", "a@\u200b",
		strings.Repeat("a", 65) + "@example.com",
		strings.Repeat("\u00e9", 33) + "@example.com",
		"a@" + strings.Repeat("b", 64) + ".example",
		"a@" + strings.Repeat("b.", 130) + "example",
	} {
		if Valid(email) {
			t.Errorf("%q is accepted", email)
		}
	}
}

func TestDisposable(t *testing.T) {
	for _, email := range []string{"a@mailinator.com", "a@MAILINATOR.com", "a@x@0-mail.com"} {
		if !Disposable(email) {
			t.Errorf("%s passes", email)
		}
	}
	for _, email := range []string{"a@example.com", "a@mailinator.example", "a@sub.mailinator.com", "a@xmail.com", ""} {
		if Disposable(email) {
			t.Errorf("%s is refused", email)
		}
	}
	// The reference has 3797, xmail.com among them.
	if n := len(disposable()); n != 3796 {
		t.Errorf("%d domains, want the reference's 3797 less xmail.com", n)
	}
}
