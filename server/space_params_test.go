package server

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"sort"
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

// Every space and memberspace query in the lexicons has param checks, and
// every space GET route goes through them.
func TestSpaceQueryParamsCoverEveryQuery(t *testing.T) {
	var lexQueries []string
	for _, dir := range []string{"space", "memberspace"} {
		files, err := filepath.Glob(filepath.Join("..", "lexicons", "com", "atproto", dir, "*.json"))
		if err != nil || len(files) == 0 {
			t.Fatalf("no lexicons in %s: %v", dir, err)
		}
		for _, f := range files {
			b, err := os.ReadFile(f)
			if err != nil {
				t.Fatal(err)
			}
			var doc struct {
				ID   string `json:"id"`
				Defs map[string]struct {
					Type string `json:"type"`
				} `json:"defs"`
			}
			if err := json.Unmarshal(b, &doc); err != nil {
				t.Fatalf("%s: %v", f, err)
			}
			if doc.Defs["main"].Type == "query" {
				lexQueries = append(lexQueries, doc.ID)
			}
		}
	}
	var checked []string
	for nsid := range spaceQueryParams {
		checked = append(checked, nsid)
	}
	sort.Strings(lexQueries)
	sort.Strings(checked)
	if strings.Join(lexQueries, " ") != strings.Join(checked, " ") {
		t.Fatalf("lexicon queries %v, param checks %v", lexQueries, checked)
	}

	n := newSpaceNet(t)
	p := n.newPDS()
	for _, r := range p.s.echo.Routes() {
		nsid, ok := strings.CutPrefix(r.Path, "/xrpc/")
		if r.Method != http.MethodGet || !ok {
			continue
		}
		if !strings.HasPrefix(nsid, "com.atproto.space.") && !strings.HasPrefix(nsid, "com.atproto.memberspace.") {
			continue
		}
		if _, ok := spaceQueryParams[nsid]; !ok {
			t.Errorf("GET %s has no param checks", r.Path)
		}
		var invalid map[string]string
		for _, c := range spaceParamsCases {
			if c.nsid == nsid {
				invalid = c.invalid
			}
		}
		if invalid == nil {
			t.Errorf("GET %s has no case in spaceParamsCases", r.Path)
			continue
		}
		// A route registered outside the query helper has no param
		// middleware, so its bad params get past it to auth.
		if res := p.get(nsid, invalid, nil); res.status != http.StatusBadRequest {
			t.Errorf("GET %s with bad params: want 400, got %d: %s", r.Path, res.status, res.raw)
		}
	}
}
