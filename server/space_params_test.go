package server

import (
	"net/http"
	"strings"
	"testing"

	"github.com/haileyok/cocoon/space"
)

// The reference PDS validates a method's query params before it
// authenticates the request (xrpc-server's createHandlerInternal runs the
// params verifier, then the auth verifier). These tests hold the space
// queries to the same order.

const (
	paramsTestSpace = "at:space/did:plc:aaaaaaaaaaaaaaaaaaaaaaaa/com.example.space/main"
	paramsTestDID   = "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb"
	paramsTestCID   = "bafyreie5737gdxlw5i64vzichcalba3z2v5n6icifvx5xytvske7mr3hpm"
)

type spaceParamsCase struct {
	nsid string
	// valid passes every check the lexicon declares.
	valid map[string]string
	// invalid breaks one of those checks.
	invalid map[string]string
}

var spaceParamsCases = []spaceParamsCase{
	{
		nsid:    "com.atproto.space.exportSpaceMeta",
		valid:   map[string]string{"space": paramsTestSpace},
		invalid: map[string]string{"space": "colibri-spaces-probe"},
	},
	{
		nsid:    "com.atproto.space.getBlob",
		valid:   map[string]string{"space": paramsTestSpace, "repo": paramsTestDID, "cid": paramsTestCID},
		invalid: map[string]string{"space": paramsTestSpace, "repo": paramsTestDID, "cid": "not-a-cid"},
	},
	{
		nsid:    "com.atproto.space.getDelegationToken",
		valid:   map[string]string{"space": paramsTestSpace},
		invalid: map[string]string{"space": "colibri-spaces-probe"},
	},
	{
		nsid:    "com.atproto.space.getLatestCommit",
		valid:   map[string]string{"space": paramsTestSpace, "repo": paramsTestDID},
		invalid: map[string]string{"space": paramsTestSpace},
	},
	{
		nsid:    "com.atproto.space.getRecord",
		valid:   map[string]string{"space": paramsTestSpace, "repo": paramsTestDID, "collection": "com.example.record", "rkey": "self"},
		invalid: map[string]string{"space": paramsTestSpace, "repo": paramsTestDID, "collection": "not an nsid", "rkey": "self"},
	},
	{
		nsid:    "com.atproto.space.getRepo",
		valid:   map[string]string{"space": paramsTestSpace, "repo": paramsTestDID},
		invalid: map[string]string{"space": paramsTestSpace, "repo": "alice"},
	},
	{
		nsid:    "com.atproto.space.getSpace",
		valid:   map[string]string{"space": paramsTestSpace},
		invalid: map[string]string{},
	},
	{
		nsid:    "com.atproto.space.listBlobs",
		valid:   map[string]string{"space": paramsTestSpace, "repo": paramsTestDID},
		invalid: map[string]string{"space": paramsTestSpace, "repo": paramsTestDID, "limit": "0"},
	},
	{
		nsid:    "com.atproto.space.listRecords",
		valid:   map[string]string{"space": paramsTestSpace, "repo": paramsTestDID},
		invalid: map[string]string{"space": paramsTestSpace, "repo": paramsTestDID, "excludeValues": "yes"},
	},
	{
		nsid:    "com.atproto.space.listRepoOps",
		valid:   map[string]string{"space": paramsTestSpace, "repo": paramsTestDID},
		invalid: map[string]string{"space": paramsTestSpace, "repo": paramsTestDID, "since": "not-a-tid"},
	},
	{
		nsid:    "com.atproto.space.listSpaces",
		valid:   map[string]string{},
		invalid: map[string]string{"spaceDid": "not-a-did"},
	},
	{
		nsid:    "com.atproto.space.listWriters",
		valid:   map[string]string{"space": paramsTestSpace},
		invalid: map[string]string{"space": "colibri-spaces-probe"},
	},
	{
		nsid:    "com.atproto.memberspace.listMembers",
		valid:   map[string]string{"space": paramsTestSpace},
		invalid: map[string]string{"space": paramsTestSpace, "limit": "1001"},
	},
}

func expectParamsErr(t *testing.T, nsid string, r xres) {
	t.Helper()
	expectErr(t, r, http.StatusBadRequest, "InvalidRequest")
	if want := "Invalid " + nsid + " params: "; !strings.HasPrefix(r.message(), want) {
		t.Fatalf("message %q does not start with %q", r.message(), want)
	}
}

func TestSpaceQueryParamsBeforeAuth(t *testing.T) {
	n := newSpaceNet(t)
	p := n.newPDS()
	alice := p.createActor("alice")

	for _, c := range spaceParamsCases {
		t.Run(c.nsid, func(t *testing.T) {
			t.Run("refuses bad params without credentials", func(t *testing.T) {
				expectParamsErr(t, c.nsid, p.get(c.nsid, c.invalid, nil))
			})
			t.Run("refuses bad params before a malformed credential", func(t *testing.T) {
				expectParamsErr(t, c.nsid, p.get(c.nsid, c.invalid, map[string]string{"Authorization": "Bearer not-a-token"}))
			})
			t.Run("refuses bad params before a space credential", func(t *testing.T) {
				expectParamsErr(t, c.nsid, p.get(c.nsid, c.invalid, map[string]string{"Authorization": space.CredentialScheme + " not-a-credential"}))
			})
			t.Run("refuses bad params from a signed-in account", func(t *testing.T) {
				expectParamsErr(t, c.nsid, alice.get(c.nsid, c.invalid))
			})
			t.Run("still requires auth for good params", func(t *testing.T) {
				r := p.get(c.nsid, c.valid, nil)
				if r.status != http.StatusUnauthorized {
					t.Fatalf("want 401, got %d: %s", r.status, r.raw)
				}
			})
		})
	}
}

// An unauthenticated client can tell a space method this PDS serves from a
// method it does not: the first fails on its params, the second on auth.
func TestSpaceMethodDistinctFromUnknownMethod(t *testing.T) {
	n := newSpaceNet(t)
	p := n.newPDS()
	params := map[string]string{"space": "colibri-spaces-probe"}

	served := p.get("com.atproto.space.getDelegationToken", params, nil)
	unknown := p.get("com.atproto.space.notARealMethod", params, nil)

	expectParamsErr(t, "com.atproto.space.getDelegationToken", served)
	if unknown.status != http.StatusUnauthorized {
		t.Fatalf("unknown method: want 401, got %d: %s", unknown.status, unknown.raw)
	}
}

// Every space query this PDS serves has a case above, so its params are checked
// before auth.
func TestSpaceQueryParamsCoverEveryQuery(t *testing.T) {
	p := newSpaceNet(t).newPDS()
	cases := map[string]spaceParamsCase{}
	for _, c := range spaceParamsCases {
		cases[c.nsid] = c
	}
	for _, r := range p.s.echo.Routes() {
		nsid, ok := strings.CutPrefix(r.Path, "/xrpc/")
		if r.Method != http.MethodGet || !ok {
			continue
		}
		if !strings.HasPrefix(nsid, "com.atproto.space.") && !strings.HasPrefix(nsid, "com.atproto.memberspace.") {
			continue
		}
		if _, ok := cases[nsid]; !ok {
			t.Errorf("GET %s has no case in spaceParamsCases", r.Path)
		}
		delete(cases, nsid)
	}
	for nsid := range cases {
		t.Errorf("%s is not served", nsid)
	}
}
