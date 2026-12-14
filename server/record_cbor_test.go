package server

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"math"
	"net/http"
	"reflect"
	"testing"

	"github.com/bluesky-social/indigo/atproto/atcrypto"
	"github.com/bluesky-social/indigo/atproto/atdata"
	atp "github.com/bluesky-social/indigo/atproto/repo"
	"github.com/bluesky-social/indigo/atproto/repo/mst"
	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/haileyok/cocoon/models"
	blocks "github.com/ipfs/go-block-format"
	"github.com/ipfs/go-cid"
	"github.com/ipfs/go-datastore"
	blockstore "github.com/ipfs/go-ipfs-blockstore"
	cbor "github.com/ipfs/go-ipld-cbor"
	"github.com/multiformats/go-multihash"
)

// Exact CBOR bytes and CID from issue #62 (blue.skymap.geo.feature with float64 coords).
const (
	issue62CBORHex = "a76474616773816d336c7269787935643572323265647479706565706f696e7465247479706577626c75652e736b796d61702e67656f2e66656174757265657469746c65647061726b66636f6f7264738182fb4041d067522f3b77fbc082214c95900000696372656174656441747818323032352d30362d31335431373a33363a33302e3430345a6b6465736372697074696f6e60"
	issue62CID     = "bafyreifgan6jsgfegs4cauz55ko7beog2og57kk3dcpz3jnlhkkfo6x7ry"
)

func mustDecodeHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("decode hex: %v", err)
	}
	return b
}

func importRawCAR(t *testing.T, did string, rawRecords map[string][]byte) []byte {
	t.Helper()
	ctx := context.Background()
	bs := blockstore.NewBlockstore(datastore.NewMapDatastore())
	r := &atp.Repo{DID: syntax.DID(did), Clock: syntax.NewTIDClock(0), MST: mst.NewEmptyTree(), RecordStore: bs}
	for path, raw := range rawRecords {
		c, err := cid.NewPrefixV1(cid.DagCBOR, multihash.SHA2_256).Sum(raw)
		if err != nil {
			t.Fatalf("cid for %s: %v", path, err)
		}
		blk, err := blocks.NewBlockWithCid(raw, c)
		if err != nil {
			t.Fatalf("block for %s: %v", path, err)
		}
		if err := bs.Put(ctx, blk); err != nil {
			t.Fatalf("put block for %s: %v", path, err)
		}
		if _, err := r.MST.Insert([]byte(path), c); err != nil {
			t.Fatalf("insert %s: %v", path, err)
		}
	}
	key, err := atcrypto.GeneratePrivateKeyK256()
	if err != nil {
		t.Fatal(err)
	}
	root, _, err := commitRepo(ctx, bs, r, key.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	keys, err := bs.AllKeysChan(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var all []blocks.Block
	for c := range keys {
		c = cid.NewCidV1(cid.DagCBOR, c.Hash())
		b, err := bs.Get(ctx, c)
		if err != nil {
			t.Fatal(err)
		}
		all = append(all, b)
	}
	return importCAR(t, []cid.Cid{root}, all)
}

func TestLegacyFloatRecordLifecycle(t *testing.T) {
	s := newTestServer(t)
	s.repoman = NewRepoMan(s)
	s.evtman = s.newTestEvtman(t)

	account := s.createTestAccount(t, "float.pds.test")
	s.seedGenesisRepo(t, account.Did, account.SigningKey)

	issue62Bytes := mustDecodeHex(t, issue62CBORHex)
	gotCID, err := cid.NewPrefixV1(cid.DagCBOR, multihash.SHA2_256).Sum(issue62Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if gotCID.String() != issue62CID {
		t.Fatalf("issue 62 fixture CID = %s, want %s", gotCID.String(), issue62CID)
	}

	// Build a second legacy float record that references both an un-uploaded
	// blob (for listMissingBlobs) and an uploaded blob (for ref-count tracking),
	// plus a normal record referencing another uploaded blob so we can exercise
	// full-repo blob recounting when another record is deleted.
	missingBlobCID, err := cid.NewPrefixV1(cid.Raw, multihash.SHA2_256).Sum([]byte("missing float blob"))
	if err != nil {
		t.Fatal(err)
	}
	const floatUploadedPayload = "uploaded float blob"
	floatUploadedBlobCID, err := cid.NewPrefixV1(cid.Raw, multihash.SHA2_256).Sum([]byte(floatUploadedPayload))
	if err != nil {
		t.Fatal(err)
	}
	uploadTestBlob(t, s, account, floatUploadedPayload)
	floatWithBlobBytes, err := atdata.MarshalCBOR(map[string]any{
		"$type": "blue.skymap.geo.feature",
		"title": "with-blob",
		"lat":   -36.848461,
		"photo": atdata.Blob{
			Ref:      atdata.CIDLink(missingBlobCID),
			MimeType: "image/jpeg",
			Size:     18,
		},
		"thumb": atdata.Blob{
			Ref:      atdata.CIDLink(floatUploadedBlobCID),
			MimeType: "text/plain",
			Size:     int64(len(floatUploadedPayload)),
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	const uploadedPayload = "uploaded normal blob"
	uploadedBlobCID, normalBlobRec := blobRecord(t, uploadedPayload)
	uploadTestBlob(t, s, account, uploadedPayload)
	normalPostBytes, err := atdata.MarshalCBOR(map[string]any(normalBlobRec))
	if err != nil {
		t.Fatal(err)
	}

	carBytes := importRawCAR(t, account.Did, map[string][]byte{
		"blue.skymap.geo.feature/3lrixycsskm2d": issue62Bytes,
		"blue.skymap.geo.feature/3lrixycsskm2e": floatWithBlobBytes,
		"app.bsky.feed.post/3lrixycsskm2f":      normalPostBytes,
	})

	// 1. Importing a repo containing legacy finite floats succeeds and keeps exact CIDs.
	if code, msg := callImportRepo(t, s, account, bytes.NewReader(carBytes)); code != 200 {
		t.Fatalf("importRepo with legacy float record: status=%d body=%s", code, msg)
	}
	assertBlobRefs(t, s, account.Did, uploadedBlobCID, 1)
	assertBlobRefs(t, s, account.Did, floatUploadedBlobCID, 1)

	// 2. listRecords returns the legacy float records with exact float values.
	{
		e, rec := newRequestContext(http.MethodGet, "/xrpc/com.atproto.repo.listRecords?repo="+account.Did+"&collection=blue.skymap.geo.feature&limit=100", "", nil)
		if err := s.handleListRecords(e); err != nil {
			t.Fatalf("handleListRecords returned error: %v", err)
		}
		if rec.Code != 200 {
			t.Fatalf("listRecords status = %d, want 200; body=%s", rec.Code, rec.Body.String())
		}
		var resp ComAtprotoRepoListRecordsResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatalf("unmarshal listRecords: %v", err)
		}
		if len(resp.Records) != 2 {
			t.Fatalf("listRecords count = %d, want 2", len(resp.Records))
		}
		var found bool
		for _, item := range resp.Records {
			if item.Cid != issue62CID {
				continue
			}
			found = true
			coords := item.Value["coords"].([]any)[0].([]any)
			if coords[0].(float64) != 35.628153107702865 || coords[1].(float64) != -580.1623946428299 {
				t.Fatalf("unexpected coords = %#v", coords)
			}
		}
		if !found {
			t.Fatalf("issue 62 record %s not found in listRecords", issue62CID)
		}
	}

	// 3. getRecord returns the legacy float record.
	{
		e, rec := newRequestContext(http.MethodGet, "/xrpc/com.atproto.repo.getRecord?repo="+account.Did+"&collection=blue.skymap.geo.feature&rkey=3lrixycsskm2d", "", nil)
		if err := s.handleRepoGetRecord(e); err != nil {
			t.Fatalf("handleRepoGetRecord: %v", err)
		}
		if rec.Code != 200 {
			t.Fatalf("getRecord status = %d, want 200; body=%s", rec.Code, rec.Body.String())
		}
		var resp ComAtprotoRepoGetRecordResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatalf("unmarshal getRecord: %v", err)
		}
		if resp.Cid != issue62CID {
			t.Fatalf("getRecord cid = %s, want %s", resp.Cid, issue62CID)
		}
		coords := resp.Value["coords"].([]any)[0].([]any)
		if coords[0].(float64) != 35.628153107702865 || coords[1].(float64) != -580.1623946428299 {
			t.Fatalf("getRecord coords = %#v", coords)
		}
	}

	// 4. listMissingBlobs finds the blob inside the float-containing record.
	{
		e, rec := newRequestContext(http.MethodGet, "/xrpc/com.atproto.repo.listMissingBlobs", "", nil)
		e.Set("repo", mustRepoActor(t, s, account.Did))
		if err := s.handleListMissingBlobs(e); err != nil {
			t.Fatalf("handleListMissingBlobs: %v", err)
		}
		if rec.Code != 200 {
			t.Fatalf("listMissingBlobs status = %d, want 200; body=%s", rec.Code, rec.Body.String())
		}
		var resp ComAtprotoRepoListMissingBlobsResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatalf("unmarshal listMissingBlobs: %v", err)
		}
		if len(resp.Blobs) != 1 || resp.Blobs[0].Cid != missingBlobCID.String() {
			t.Fatalf("listMissingBlobs = %+v, want [%s]", resp.Blobs, missingBlobCID.String())
		}
	}

	// 5. Deleting an unrelated record that frees a blob triggers full-repo
	// recounting (countBlobRefs) and succeeds even while float records exist.
	{
		body, _ := json.Marshal(map[string]any{
			"repo":       account.Did,
			"collection": "app.bsky.feed.post",
			"rkey":       "3lrixycsskm2f",
		})
		e, rec := newRequestContext(http.MethodPost, "/xrpc/com.atproto.repo.deleteRecord", string(body), nil)
		e.Set("repo", mustRepoActor(t, s, account.Did))
		e.Set("credentialKind", credentialLegacyAccess)
		if err := s.handleDeleteRecord(e); err != nil {
			t.Fatalf("deleteRecord (normal post): %v", err)
		}
		if rec.Code != 200 {
			t.Fatalf("deleteRecord (normal post) status = %d, want 200; body=%s", rec.Code, rec.Body.String())
		}
	}

	// 6. Updating a legacy float record to a valid record succeeds and releases its blob.
	{
		body, _ := json.Marshal(map[string]any{
			"repo":       account.Did,
			"collection": "blue.skymap.geo.feature",
			"rkey":       "3lrixycsskm2e",
			"record": map[string]any{
				"$type": "blue.skymap.geo.feature",
				"title": "updated-without-float",
			},
		})
		e, rec := newRequestContext(http.MethodPost, "/xrpc/com.atproto.repo.putRecord", string(body), nil)
		e.Set("repo", mustRepoActor(t, s, account.Did))
		e.Set("credentialKind", credentialLegacyAccess)
		if err := s.handlePutRecord(e); err != nil {
			t.Fatalf("putRecord (replacing float record): %v", err)
		}
		if rec.Code != 200 {
			t.Fatalf("putRecord (replacing float record) status = %d, want 200; body=%s", rec.Code, rec.Body.String())
		}
		var remaining int64
		if err := s.db.Client().Model(&models.Blob{}).Where("did = ? AND cid = ?", account.Did, floatUploadedBlobCID.Bytes()).Count(&remaining).Error; err != nil {
			t.Fatal(err)
		}
		if remaining != 0 {
			t.Fatalf("replaced float record's unreferenced blob still exists: count=%d", remaining)
		}
	}

	// 7. Deleting the legacy float record itself succeeds.
	{
		body, _ := json.Marshal(map[string]any{
			"repo":       account.Did,
			"collection": "blue.skymap.geo.feature",
			"rkey":       "3lrixycsskm2d",
		})
		e, rec := newRequestContext(http.MethodPost, "/xrpc/com.atproto.repo.deleteRecord", string(body), nil)
		e.Set("repo", mustRepoActor(t, s, account.Did))
		e.Set("credentialKind", credentialLegacyAccess)
		if err := s.handleDeleteRecord(e); err != nil {
			t.Fatalf("deleteRecord (float record): %v", err)
		}
		if rec.Code != 200 {
			t.Fatalf("deleteRecord (float record) status = %d, want 200; body=%s", rec.Code, rec.Body.String())
		}
		var count int64
		if err := s.db.Client().Model(&models.Record{}).Where("did = ? AND nsid = ? AND rkey = ?", account.Did, "blue.skymap.geo.feature", "3lrixycsskm2d").Count(&count).Error; err != nil {
			t.Fatal(err)
		}
		if count != 0 {
			t.Fatalf("deleted float record still in db")
		}
	}

	// 8. New writes containing floats are still rejected without mutating repo state.
	for _, tc := range []struct {
		name    string
		path    string
		payload map[string]any
	}{
		{
			name: "createRecord",
			path: "/xrpc/com.atproto.repo.createRecord",
			payload: map[string]any{
				"repo":       account.Did,
				"collection": "blue.skymap.geo.feature",
				"record": map[string]any{
					"$type":  "blue.skymap.geo.feature",
					"coords": [][]float64{{35.628153, -580.162394}},
				},
			},
		},
		{
			name: "putRecord",
			path: "/xrpc/com.atproto.repo.putRecord",
			payload: map[string]any{
				"repo":       account.Did,
				"collection": "blue.skymap.geo.feature",
				"rkey":       "3lrixycsskm2g",
				"record": map[string]any{
					"$type":  "blue.skymap.geo.feature",
					"coords": [][]float64{{35.628153, -580.162394}},
				},
			},
		},
		{
			name: "applyWrites_create",
			path: "/xrpc/com.atproto.repo.applyWrites",
			payload: map[string]any{
				"repo": account.Did,
				"writes": []map[string]any{{
					"$type":      "com.atproto.repo.applyWrites#create",
					"collection": "blue.skymap.geo.feature",
					"rkey":       "3lrixycsskm2h",
					"value": map[string]any{
						"$type":  "blue.skymap.geo.feature",
						"coords": [][]float64{{35.628153, -580.162394}},
					},
				}},
			},
		},
		{
			name: "applyWrites_update",
			path: "/xrpc/com.atproto.repo.applyWrites",
			payload: map[string]any{
				"repo": account.Did,
				"writes": []map[string]any{{
					"$type":      "com.atproto.repo.applyWrites#update",
					"collection": "blue.skymap.geo.feature",
					"rkey":       "3lrixycsskm2e",
					"value": map[string]any{
						"$type":  "blue.skymap.geo.feature",
						"coords": [][]float64{{35.628153, -580.162394}},
					},
				}},
			},
		},
	} {
		t.Run("rejects_"+tc.name, func(t *testing.T) {
			before := importState(t, s, account.Did)
			body, _ := json.Marshal(tc.payload)
			e, rec := newRequestContext(http.MethodPost, tc.path, string(body), nil)
			e.Set("repo", mustRepoActor(t, s, account.Did))
			e.Set("credentialKind", credentialLegacyAccess)
			var err error
			switch tc.name {
			case "createRecord":
				err = s.handleCreateRecord(e)
			case "putRecord":
				err = s.handlePutRecord(e)
			default:
				err = s.handleApplyWrites(e)
			}
			if err != nil {
				t.Fatalf("%s returned unexpected err: %v", tc.name, err)
			}
			if rec.Code == 200 {
				t.Fatalf("%s with float succeeded unexpectedly: %s", tc.name, rec.Body.String())
			}
			after := importState(t, s, account.Did)
			if !reflect.DeepEqual(after, before) {
				t.Fatalf("%s mutated repo state after rejecting float", tc.name)
			}
		})
	}

	// 9. Importing a repo containing NaN or Inf floats is still rejected.
	for _, tc := range []struct {
		name string
		val  float64
	}{
		{"NaN", math.NaN()},
		{"+Inf", math.Inf(1)},
		{"-Inf", math.Inf(-1)},
	} {
		t.Run("import_rejects_"+tc.name, func(t *testing.T) {
			raw, err := cbor.DumpObject(map[string]any{
				"$type": "blue.skymap.geo.feature",
				"val":   tc.val,
			})
			if err != nil {
				t.Fatal(err)
			}
			badCAR := importRawCAR(t, account.Did, map[string][]byte{
				"blue.skymap.geo.feature/3lrixycsskm2z": raw,
			})
			if code, _ := callImportRepo(t, s, account, bytes.NewReader(badCAR)); code != 400 {
				t.Fatalf("importRepo with %s: status = %d, want 400", tc.name, code)
			}
		})
	}
}

func TestUnmarshalRecordCBOR(t *testing.T) {
	blobCID1, err := cid.NewPrefixV1(cid.Raw, multihash.SHA2_256).Sum([]byte("modern blob"))
	if err != nil {
		t.Fatal(err)
	}
	blobCID2, err := cid.NewPrefixV1(cid.Raw, multihash.SHA2_256).Sum([]byte("legacy blob"))
	if err != nil {
		t.Fatal(err)
	}
	linkCID := cid.MustParse("bafkreigh2akiscaildc5fyk3eg6s6yxu2o2geslabjmxxmjmwkw2lxqg2e")

	t.Run("preserves_finite_floats_and_atproto_types", func(t *testing.T) {
		raw, err := cbor.DumpObject(map[string]any{
			"$type":      "com.example.geo",
			"lat":        35.628153107702865,
			"wholeFloat": 123.0,
			"negZero":    math.Copysign(0, -1),
			"hugeFloat":  1e30,
			"link":       linkCID,
			"raw":        []byte("hello"),
			"blob": map[string]any{
				"$type":    "blob",
				"mimeType": "image/png",
				"ref":      blobCID1,
				"size":     42,
			},
			"legacyBlob": map[string]any{
				"mimeType": "image/jpeg",
				"cid":      blobCID2.String(),
			},
			"legacyBlobCIDLink": map[string]any{
				"mimeType": "image/jpeg",
				"cid":      blobCID2,
			},
			"legacyBlobRawBytes": map[string]any{
				"mimeType": "image/jpeg",
				"cid":      blobCID2.Bytes(),
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		got, err := unmarshalRecordCBOR(raw)
		if err != nil {
			t.Fatalf("unmarshalRecordCBOR: %v", err)
		}
		if got["lat"] != 35.628153107702865 {
			t.Fatalf("lat = %#v", got["lat"])
		}
		if v, ok := got["wholeFloat"].(int64); !ok || v != 123 {
			t.Fatalf("wholeFloat = %#v (%T), want int64(123)", got["wholeFloat"], got["wholeFloat"])
		}
		if v, ok := got["negZero"].(int64); !ok || v != 0 {
			t.Fatalf("negZero = %#v (%T), want int64(0)", got["negZero"], got["negZero"])
		}
		if got["hugeFloat"] != 1e30 {
			t.Fatalf("hugeFloat = %#v", got["hugeFloat"])
		}
		if got["link"] != atdata.CIDLink(linkCID) {
			t.Fatalf("link = %#v", got["link"])
		}
		if !bytes.Equal(got["raw"].(atdata.Bytes), []byte("hello")) {
			t.Fatalf("raw = %#v", got["raw"])
		}
		blobs := atdata.ExtractBlobs(got)
		if len(blobs) != 4 {
			t.Fatalf("extracted %d blobs, want 4: %+v", len(blobs), blobs)
		}
		// Must serialize cleanly to ATProto JSON ($link, $bytes, blobs, numbers).
		encoded, err := json.Marshal(got)
		if err != nil {
			t.Fatalf("json.Marshal: %v", err)
		}
		var roundtrip map[string]any
		if err := json.Unmarshal(encoded, &roundtrip); err != nil {
			t.Fatalf("json.Unmarshal: %v", err)
		}
		if roundtrip["link"].(map[string]any)["$link"] != linkCID.String() {
			t.Fatalf("JSON $link = %#v", roundtrip["link"])
		}
		if roundtrip["raw"].(map[string]any)["$bytes"] != "aGVsbG8" {
			t.Fatalf("JSON $bytes = %#v", roundtrip["raw"])
		}
	})

	t.Run("rejects_invalid_records", func(t *testing.T) {
		mustDump := func(v any) []byte {
			t.Helper()
			b, err := cbor.DumpObject(v)
			if err != nil {
				t.Fatal(err)
			}
			return b
		}
		cases := []struct {
			name string
			raw  []byte
		}{
			{"NaN", mustDump(map[string]any{"$type": "com.example.x", "n": math.NaN()})},
			{"+Inf", mustDump(map[string]any{"$type": "com.example.x", "n": math.Inf(1)})},
			{"-Inf", mustDump(map[string]any{"$type": "com.example.x", "n": math.Inf(-1)})},
			{"float_blob_size", mustDump(map[string]any{
				"$type": "com.example.x",
				"b": map[string]any{
					"$type":    "blob",
					"mimeType": "text/plain",
					"ref":      blobCID1,
					"size":     12.5,
				},
			})},
			{"empty_type_with_float", mustDump(map[string]any{"$type": "", "x": 1.5})},
			{"bad_link_with_float", mustDump(map[string]any{"$type": "com.example.x", "x": 1.5, "l": map[string]any{"$link": "not-a-cid"}})},
			{"extra_field_on_link", mustDump(map[string]any{"$type": "com.example.x", "x": 1.5, "l": map[string]any{"$link": linkCID.String(), "extra": 1}})},
			{"bad_bytes_with_float", mustDump(map[string]any{"$type": "com.example.x", "x": 1.5, "b": map[string]any{"$bytes": "!!!not-base64!!!"}})},
			{"top_level_array", mustDump([]any{1.5})},
			{"top_level_link", mustDump(map[string]any{"$link": linkCID.String()})},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				if _, err := unmarshalRecordCBOR(tc.raw); err == nil {
					t.Fatalf("expected error for %s, got nil", tc.name)
				}
			})
		}
	})
}
