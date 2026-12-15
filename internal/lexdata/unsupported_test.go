package lexdata

import (
	"strings"
	"testing"
)

// An unsupported link is named in go-cid's canonical text, whatever form
// the client sent it in.
func TestUnsupportedCIDMessageIsCanonical(t *testing.T) {
	const v0 = "QmYwAPJzv5CZsnA625s3Xf2nemtYgPpHdWEz79ojWnPbdG"
	for _, in := range []string{v0, "z" + v0, "/ipfs/" + v0} {
		_, err := ParseJSON([]byte(`{"$type":"x","l":{"$link":"` + in + `"}}`))
		if err == nil || !strings.Contains(err.Error(), "unsupported CID in record: "+v0) || strings.Contains(err.Error(), "z"+v0) {
			t.Fatalf("%s: %v", in, err)
		}
	}
}
