package server

import "testing"

// A method whose lexicon has no output answers an empty 200, which the test
// client checks for each. These two have one, and answer an empty object.
func TestSpaceEmptyResponses(t *testing.T) {
	pds := newSpaceNet(t).newPDS()
	alice := pds.createActor("alice")
	sp := createSpace(t, alice, spaceOpts{})
	mustOK(t, doWrite(alice, sp, writeOpts{rkey: "a"}))
	for _, res := range []xres{
		doDel(alice, sp, "", "a"), // deleted
		doDel(alice, sp, "", "a"), // already gone
		clearRecords(alice, sp),
	} {
		if mustOK(t, res); res.body == nil || len(res.body) != 0 {
			t.Errorf("answered %q, want an empty object", res.raw)
		}
	}
	mustOK(t, removeWriter(alice, sp, alice))
	mustOK(t, alice.post("com.atproto.space.deleteSpace", map[string]any{"space": sp}))
	mustOK(t, alice.post("com.atproto.space.deleteSpace", map[string]any{"space": sp})) // again
}
