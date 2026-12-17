package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/ipfs/go-cid"
	"github.com/jcalabro/atmos/cbor"
	"github.com/multiformats/go-multibase"
)

// Request CIDs are parsed with go-cid's rules: any multibase and any
// well-formed CID. One atmos cannot represent (a CIDv0, another codec) gets
// the answer go-cid gave: it names nothing cocoon stores.

func cidErrorName(t *testing.T, body []byte) string {
	t.Helper()
	var got struct{ Error, Message string }
	if err := json.Unmarshal(body, &got); err != nil {
		t.Fatalf("%s: %v", body, err)
	}
	return got.Error
}

func TestGetBlocksCIDParams(t *testing.T) {
	s := newTestServer(t)
	acct := s.createTestAccount(t, "blocks.pds.test")
	aroot, _ := s.seedGenesisRepo(t, acct.Did, acct.SigningKey)
	root := ipfscompatToIPFS(aroot)
	z, err := root.StringOfBase(multibase.Base58BTC)
	if err != nil {
		t.Fatal(err)
	}
	v0 := cid.NewCidV0(root.Hash())
	pb := cid.NewCidV1(cid.DagProtobuf, root.Hash())

	get := func(cids ...string) (int, string) {
		q := url.Values{"did": {acct.Did}, "cids": cids}
		e, rec := newRequestContext(http.MethodGet, "/xrpc/com.atproto.sync.getBlocks?"+q.Encode(), "", nil)
		if err := s.handleGetBlocks(e); err != nil {
			t.Fatal(err)
		}
		return rec.Code, rec.Body.String()
	}
	if code, body := get(root.String(), root.String()); code != 200 {
		t.Fatalf("duplicate root: %d %s", code, body)
	}
	// A CID in another encoding isn't a CID string in a lexicon's sense.
	if code, body := get(z); code != 400 || cidErrorName(t, []byte(body)) != "InvalidRequest" {
		t.Fatalf("base58 root: %d %s", code, body)
	}
	for _, c := range []cid.Cid{v0, pb} {
		code, body := get(c.String())
		want := `{"error":"InvalidRequest","message":"Could not find cids: ` + c.String() + `"}`
		if code != 400 || strings.TrimSpace(body) != want {
			t.Fatalf("%s: %d %s, want 400 %s", c, code, body, want)
		}
	}
	if code, body := get("not-a-cid"); code != 400 || cidErrorName(t, []byte(body)) != "InvalidRequest" {
		t.Fatalf("malformed: %d %s", code, body)
	}
}

func TestGetBlobCIDParams(t *testing.T) {
	s := newTestServer(t)
	s.repoman = NewRepoMan(s)
	s.evtman = s.newTestEvtman(t)
	account := s.createTestAccount(t, "blob.pds.test")
	s.seedGenesisRepo(t, account.Did, account.SigningKey)
	const payload = "a public blob"
	c, rec := blobRecord(t, payload)
	uploadTestBlob(t, s, account, payload)
	mustApply(t, s, account.Did, Op{Type: OpTypeCreate, Collection: "app.bsky.feed.post", Rkey: strPtr("one"), Record: &rec})

	g, err := cid.Cast(c.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	get := func(param string) (int, string) {
		e, w := newRequestContext("GET", fmt.Sprintf("/xrpc/com.atproto.sync.getBlob?did=%s&cid=%s", account.Did, url.QueryEscape(param)), "", nil)
		if err := s.handleSyncGetBlob(e); err != nil {
			t.Fatal(err)
		}
		return w.Code, w.Body.String()
	}
	z, err := g.StringOfBase(multibase.Base58BTC)
	if err != nil {
		t.Fatal(err)
	}
	if code, body := get(c.String()); code != 200 || body != payload {
		t.Fatalf("%d %q", code, body)
	}
	for _, p := range []string{cid.NewCidV0(g.Hash()).String(), cid.NewCidV1(cid.DagCBOR, g.Hash()).String()} {
		if code, body := get(p); code != 400 || cidErrorName(t, []byte(body)) != "BlobNotFound" {
			t.Fatalf("%s: %d %s, want BlobNotFound", p, code, body)
		}
	}
	for _, p := range []string{"not-a-cid", z, "/ipfs/" + c.String()} {
		if code, body := get(p); code != 400 || cidErrorName(t, []byte(body)) != "InvalidRequest" {
			t.Fatalf("%s: %d %s, want InvalidRequest", p, code, body)
		}
	}
}

func TestGetRecordCIDParam(t *testing.T) {
	s := newTestServer(t)
	s.repoman = NewRepoMan(s)
	s.evtman = s.newTestEvtman(t)
	account := s.createTestAccount(t, "record.pds.test")
	s.seedGenesisRepo(t, account.Did, account.SigningKey)
	mustApply(t, s, account.Did, Op{Type: OpTypeCreate, Collection: "app.bsky.feed.post", Rkey: strPtr("one"), Record: rmPostRecord("hi")})
	var stored struct{ Cid string }
	if err := s.db.Client().Raw("SELECT cid FROM records WHERE did = ?", account.Did).Scan(&stored).Error; err != nil || stored.Cid == "" {
		t.Fatalf("record cid: %v", err)
	}
	get := func(c string) (int, string) {
		q := url.Values{"repo": {account.Did}, "collection": {"app.bsky.feed.post"}, "rkey": {"one"}, "cid": {c}}
		e, w := newRequestContext("GET", "/xrpc/com.atproto.repo.getRecord?"+q.Encode(), "", nil)
		if err := s.handleRepoGetRecord(e); err != nil {
			t.Fatal(err)
		}
		return w.Code, errorName(w)
	}
	if code, name := get(stored.Cid); code != 200 {
		t.Fatalf("matching cid: %d %s", code, name)
	}
	// Syntax-valid but not this record's cid.
	if code, name := get(cbor.ComputeCID(cbor.CodecDagCBOR, []byte("other")).String()); code != 400 || name != "RecordNotFound" {
		t.Fatalf("other cid: %d %s", code, name)
	}
	// What indigo's syntax.ParseCID refused is the client's mistake.
	for _, bad := range []string{"short", "Qmbcdefghijklmnopqrstuvwxyz", "has-a-dash-in-it"} {
		if code, name := get(bad); code != 400 || name != "InvalidRequest" {
			t.Fatalf("%q: %d %s", bad, code, name)
		}
	}
}
