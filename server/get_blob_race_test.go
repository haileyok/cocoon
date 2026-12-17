package server

import (
	"net/http"
	"strings"
	"testing"

	"gorm.io/gorm"

	"github.com/haileyok/cocoon/internal/repomodel"
)

// A blob freed while it is being read is either served whole or not found.
// Its row and its bytes are read in two statements, and a delete between them
// gave 200 with an empty body, which a client or CDN would keep as the blob.
func TestGetBlobFreedWhileReading(t *testing.T) {
	s, acct := endpointTestServer(t)
	s.repoman = NewRepoMan(s)
	s.evtman = s.newTestEvtman(t)
	s.seedGenesisRepo(t, acct.Did, acct.SigningKey)
	const data = "some blob bytes"
	uploadTestBlob(t, s, acct, data)
	c := repomodel.SumRawCID([]byte(data)).String()
	db := s.db.Client()
	if err := db.Exec("INSERT INTO public_blob_refs (did, nsid, rkey, blob_cid) VALUES (?, 'app.bsky.feed.post', 'k', ?)", acct.Did, c).Error; err != nil {
		t.Fatal(err)
	}
	target := "/xrpc/com.atproto.sync.getBlob?did=" + acct.Did + "&cid=" + c
	if w := serve(s, http.MethodGet, target, "", nil); w.Code != 200 || w.Body.String() != data {
		t.Fatalf("getBlob: %d %q", w.Code, w.Body.String())
	}

	freed := false
	if err := watched(db).Callback().Row().Before("gorm:row").Register("test:free", func(tx *gorm.DB) {
		if freed || !strings.Contains(tx.Statement.SQL.String(), "blob_parts") {
			return
		}
		freed = true
		for _, q := range []string{"DELETE FROM blob_parts", "DELETE FROM blobs"} {
			if err := db.Exec(q).Error; err != nil {
				t.Error(err)
			}
		}
	}); err != nil {
		t.Fatal(err)
	}
	w := serve(s, http.MethodGet, target, "", nil)
	if !freed {
		t.Fatal("the blob was not freed")
	}
	if w.Code != 400 || !strings.Contains(w.Body.String(), "BlobNotFound") {
		t.Errorf("getBlob of a blob freed while reading: %d %q, want 400 BlobNotFound", w.Code, w.Body.String())
	}
}
