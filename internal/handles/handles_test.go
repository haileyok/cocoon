package handles

import (
	"encoding/base64"
	"strings"
	"testing"
)

func TestReserved(t *testing.T) {
	for _, name := range []string{"admin", "support", "about", "pds", "bsky", "xrpc", "www"} {
		if !Reserved(name) {
			t.Errorf("%s is not reserved", name)
		}
	}
	for _, name := range []string{"", "alice", "admin2", "Admin"} {
		if Reserved(name) {
			t.Errorf("%q is reserved", name)
		}
	}
	if n := len(reserved()); n != 1029 {
		t.Errorf("%d names, the reference has 1029", n)
	}
}

func TestHasSlur(t *testing.T) {
	plain := func(s string) string {
		b, err := base64.StdEncoding.DecodeString(s)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	k, f := plain("a2lrZQ=="), plain("ZmFn")
	for _, handle := range []string{
		k + ".pds.test",
		f + "s.pds.test",
		strings.ReplaceAll(k, "i", "1") + ".pds.test",
		"a-" + k + ".pds.test",
		plain("eG5pZ2dlcng=") + ".pds.test",  // this one anywhere
		plain("bmktZy1nZXI=") + "x.pds.test", // and through punctuation
	} {
		if !HasSlur(handle) {
			t.Errorf("%s passes", base64.StdEncoding.EncodeToString([]byte(handle)))
		}
	}
	for _, handle := range []string{"alice.pds.test", "scunthorpe.pds.test", "x" + k + ".pds.test", f + "in.pds.test"} {
		if HasSlur(handle) {
			t.Errorf("%s is refused", handle)
		}
	}
}
