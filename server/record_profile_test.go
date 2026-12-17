package server

import (
	"strings"
	"testing"

	"github.com/haileyok/cocoon/internal/lexdata"
	"github.com/jcalabro/atmos/cbor"
)

// A profile from 2023 has its avatar as {"cid", "mimeType"}. A client that
// edits the profile sends that back; it is stored as today's blob.
func TestPutProfileUpgradesLegacyBlobs(t *testing.T) {
	s := newRecordWriteServer(t)
	upload := func(content string) string {
		uploadAs(t, s.Server, s.acct, content, "image/png")
		return cbor.ComputeCID(cbor.CodecRaw, []byte(content)).String()
	}
	avatar, banner := upload("an avatar"), upload("some banner")
	// Before sizes were recorded.
	if err := s.db.Client().Exec("UPDATE blobs SET size = NULL, mime_type = NULL WHERE size = ?", len("some banner")).Error; err != nil {
		t.Fatal(err)
	}
	missing := cbor.ComputeCID(cbor.CodecRaw, []byte("never uploaded")).String()
	legacy := func(cid string) string { return `{"cid":"` + cid + `","mimeType":"image/png"}` }
	put := func(collection, rkey, record string) (int, map[string]any) {
		return s.post(t, "putRecord", `{"repo":"$DID","collection":"`+collection+`","rkey":"`+rkey+`","record":`+record+`}`)
	}
	old := `{"displayName":"a","avatar":` + legacy(avatar) + `,"banner":` + legacy(banner) + `}`

	if code, out := put("app.bsky.actor.profile", "self", old); code != 400 || out["message"] != `Invalid app.bsky.actor.profile record: Expected blob value type (got {"cid": ..., "mimeType": ...}) at $.record.avatar` {
		t.Fatalf("new profile: %d %v", code, out)
	}
	if code, out := put("app.bsky.actor.profile", "self", `{"displayName":"b"}`); code != 200 {
		t.Fatalf("new profile: %d %v", code, out)
	}
	if code, out := put("app.bsky.actor.profile", "self", old); code != 200 {
		t.Fatalf("edited profile: %d %v", code, out)
	}
	v, err := lexdata.DecodeStoredRecord(s.records(t)[0].Value)
	if err != nil {
		t.Fatal(err)
	}
	for field, want := range map[string]lexdata.Blob{
		"avatar": {MimeType: "image/png", Size: 9, Ref: lexdata.CIDLink(cbor.ComputeCID(cbor.CodecRaw, []byte("an avatar")))},
		"banner": {MimeType: "image/png", Size: 11, Ref: lexdata.CIDLink(cbor.ComputeCID(cbor.CodecRaw, []byte("some banner")))},
	} {
		if v[field] != want {
			t.Errorf("%s stored as %#v", field, v[field])
		}
	}

	if code, out := put("app.bsky.actor.profile", "self", strings.ReplaceAll(old, avatar, missing)); code != 400 || out["message"] != "Blob not found" {
		t.Errorf("avatar that is not stored: %d %v", code, out)
	}
	if code, out := put("app.bsky.actor.profile", "self", `{"other":`+legacy(avatar)+`}`); code != 400 || out["message"] != "Legacy blobs are not allowed ("+avatar+")" {
		t.Errorf("legacy blob in another field: %d %v", code, out)
	}
	if code, out := put("com.example.foo", "self", `{"avatar":1}`); code != 200 {
		t.Fatalf("another collection: %d %v", code, out)
	}
	if code, out := put("com.example.foo", "self", old); code != 400 || out["message"] != "Legacy blobs are not allowed ("+banner+")" {
		t.Errorf("another collection: %d %v", code, out)
	}
}
