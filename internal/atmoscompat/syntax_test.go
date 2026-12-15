package atmoscompat

import (
	"testing"

	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/jcalabro/atmos"
)

// Seed cases for parser accept/reject parity. Step 1 extends this to a large
// generated input set.
func TestSyntaxParity(t *testing.T) {
	check := func(kind, s string, ie, ae error) {
		t.Helper()
		if (ie == nil) != (ae == nil) {
			t.Errorf("%s %q: indigo err=%v atmos err=%v", kind, s, ie, ae)
		}
	}
	for _, s := range []string{"3l3qo2vutsw2b", "2222222222222", "", "zzzzzzzzzzzzz"} {
		_, ie := syntax.ParseTID(s)
		_, ae := atmos.ParseTID(s)
		check("tid", s, ie, ae)
	}
	for _, s := range []string{"alice.test", "xn--ls8h.test", "a.b", "foo.local", "did:web:x", "ALICE.TEST", ""} {
		_, ie := syntax.ParseHandle(s)
		_, ae := atmos.ParseHandle(s)
		check("handle", s, ie, ae)
	}
	for _, s := range []string{"did:plc:abc234", "did:web:example.com", "did:web:localhost%3A2583", "did:key:z6Mk", "did:PLC:x", ""} {
		_, ie := syntax.ParseDID(s)
		_, ae := atmos.ParseDID(s)
		check("did", s, ie, ae)
	}
	for _, s := range []string{"self", "3l3qo2vutsw2b", "a:b", "..", ".", "~x", ""} {
		_, ie := syntax.ParseRecordKey(s)
		_, ae := atmos.ParseRecordKey(s)
		check("rkey", s, ie, ae)
	}
	if ic, ac := syntax.NewTIDFromInteger(123456789), atmos.NewTIDFromInteger(123456789); ic.String() != string(ac) {
		t.Errorf("TID from integer: indigo=%s atmos=%s", ic, ac)
	}
}
