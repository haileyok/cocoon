package server

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/haileyok/cocoon/space"
)

// queryForms are ways to name a param in a query string. A reader that takes the
// first value and one that takes the first that is not empty, or that decodes
// names differently, disagree about most of them.
func queryForms(name, value string) []string {
	named := name + "=" + url.QueryEscape(value)
	escaped := fmt.Sprintf("%%%02x%s=%s", name[0], name[1:], url.QueryEscape(value))
	return []string{
		named, escaped,
		name + "=&" + named, name + "&" + named, named + "&" + name + "=", named + "&" + name, "&&" + named, "=x&" + named,
		name + "=&" + escaped, escaped + "&" + name + "=",
		strings.ToUpper(name) + "=x&" + named, name + "[]=x&" + named,
	}
}

// A space read checks the space and repo it serves, however the query names
// them: a credential for one space, or for one repo in it, reaches no other.
func TestSpaceReadChecksWhatItServes(t *testing.T) {
	n := newSpaceNet(t)
	p := n.newPDS()
	alice, bob, carol := p.createActor("alice"), p.createActor("bob"), p.createActor("carol")
	own := createSpace(t, alice, spaceOpts{skey: "own", members: []*actor{bob, carol}})
	other := createSpace(t, alice, spaceOpts{skey: "other", members: []*actor{bob}})
	blob, blobCid := spaceBlobsUpload(t, alice, []byte("a private blob"))
	for _, sp := range []string{own, other} {
		mustOK(t, alice.post("com.atproto.space.createRecord", map[string]any{"space": sp, "repo": alice.did, "collection": "com.example.note", "rkey": "one",
			"record": map[string]any{"text": "private", "blob": blob}}))
		mustOK(t, doWrite(bob, sp, writeOpts{text: "bob's"}))
	}
	cred := credentialFor(t, carol, p, own)

	routes := []struct{ nsid, rest string }{
		{"com.atproto.space.getRecord", "&collection=com.example.note&rkey=one"},
		{"com.atproto.space.listRecords", ""},
		{"com.atproto.space.listRepoOps", ""},
		{"com.atproto.space.getLatestCommit", ""},
		{"com.atproto.space.getRepo", ""},
		{"com.atproto.space.getBlob", "&cid=" + blobCid},
		{"com.atproto.space.listBlobs", ""},
	}
	withCredential := func(nsid, query string) xres {
		h := cred.headers(t, alice.did)
		if profile, ok := macProfiles[nsid]; ok {
			enc, err := space.Encapsulate(cred.kemKey(t, alice.did))
			if err != nil {
				t.Fatal(err)
			}
			h["Accept-Signature"] = space.FormatMacRequest(profile, enc.KeyShare)
		}
		return n.do(http.MethodGet, p.url, nsid+"?"+query, nil, nil, h)
	}
	asCarol := func(nsid, query string) xres {
		return n.do(http.MethodGet, p.url, nsid+"?"+query, nil, nil, carol.auth())
	}
	refused := func(t *testing.T, what string, r xres) {
		t.Helper()
		if r.status < 400 || r.status > 499 {
			t.Errorf("%s: %d %.200s, want a refusal", what, r.status, r.raw)
		}
	}

	for _, r := range routes {
		t.Run(r.nsid, func(t *testing.T) {
			aliceRepo, ownSpace := "&repo="+alice.did, "&space="+url.QueryEscape(own)
			for _, form := range queryForms("space", own) {
				if res := withCredential(r.nsid, form+aliceRepo+r.rest); res.status != 200 {
					t.Errorf("its own space as %s: %d %s", form, res.status, res.raw)
				}
			}
			for _, form := range append(queryForms("space", other),
				"space="+url.QueryEscape(own)+"&space="+url.QueryEscape(other),
				"space="+url.QueryEscape(other)+"&space="+url.QueryEscape(own)) {
				refused(t, "another space as "+form, withCredential(r.nsid, form+aliceRepo+r.rest))
			}
			for _, form := range append(queryForms("repo", bob.did),
				"repo="+alice.did+"&repo="+bob.did, "repo="+bob.did+"&repo="+alice.did) {
				refused(t, "another repo as "+form, withCredential(r.nsid, form+ownSpace+r.rest))
				refused(t, "a session for another repo as "+form, asCarol(r.nsid, form+ownSpace+r.rest))
			}
			for _, form := range append(queryForms("repo", alice.did), "repo="+carol.did+"&repo="+alice.did) {
				refused(t, "a session for another repo as "+form, asCarol(r.nsid, form+ownSpace+r.rest))
			}
		})
	}

	// These check the space only.
	t.Run("com.atproto.space.listWriters", func(t *testing.T) {
		for _, form := range queryForms("space", own) {
			if res := withCredential("com.atproto.space.listWriters", form); res.status != 200 {
				t.Errorf("its own space as %s: %d %s", form, res.status, res.raw)
			}
		}
		for _, form := range queryForms("space", other) {
			refused(t, "another space as "+form, withCredential("com.atproto.space.listWriters", form))
		}
	})
	for _, nsid := range []string{"com.atproto.space.getSpace", "com.atproto.space.exportSpaceMeta", "com.atproto.memberspace.listMembers"} {
		t.Run(nsid, func(t *testing.T) {
			for _, form := range queryForms("space", own) {
				refused(t, "a member as "+form, asCarol(nsid, form))
			}
		})
	}
}

// The values a body is checked by are the ones it is written with, also when
// it names a property twice.
func TestSpaceWriteChecksWhatItWrites(t *testing.T) {
	n := newSpaceNet(t)
	p := n.newPDS()
	alice, bob := p.createActor("alice"), p.createActor("bob")
	sp := createSpace(t, alice, spaceOpts{members: []*actor{bob}})

	write := func(extra string) xres {
		return bob.post("com.atproto.space.createRecord", []byte(fmt.Sprintf(
			`{"space":%q,"repo":%q,"collection":"com.example.note","record":{}%s}`, sp, bob.did, extra)))
	}
	for _, extra := range []string{
		`,"repo":"` + alice.did + `"`,
		`,"\u0072epo":"` + alice.did + `"`,
		`,"collection":"` + collPolicy + `"`,
		`,"rkey":"ok","rkey":"a/b"`,
		`,"rkey":"ok","\u0072key":"a/b"`,
		`,"rkey":"ok","rkey":null`,
		`,"space":"nope"`,
	} {
		if r := write(extra); r.status < 400 || r.status > 499 {
			t.Errorf("%s: %d %s, want a refusal", extra, r.status, r.raw)
		}
	}
	// The last of two counts, and names are exact.
	for extra, rkey := range map[string]string{
		`,"rkey":"a/b","rkey":"last"`:  "last",
		`,"rkey":"exact","Rkey":"a/b"`: "exact",
	} {
		if r := mustOK(t, write(extra)); !strings.HasSuffix(r.str("uri"), "/com.example.note/"+rkey) {
			t.Errorf("%s wrote %s", extra, r.str("uri"))
		}
	}
}
