package server

import (
	"encoding/json"
	"fmt"
	mrand "math/rand/v2"
	"net/http"
	"net/url"
	"reflect"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/haileyok/cocoon/internal/lexdata"
	"github.com/haileyok/cocoon/models"
	"github.com/ipfs/go-cid"
)

func TestListMissingBlobsPagination(t *testing.T) {
	for _, limit := range []string{"1", "2", "500", ""} {
		t.Run("limit="+limit, func(t *testing.T) {
			s := newTestServer(t)
			account := s.createTestAccount(t, "missing.pds.test")
			other := s.createTestAccount(t, "other.pds.test")
			count := 5
			if limit == "500" || limit == "" {
				count = 503
			}
			values := make(map[string][]byte)
			var all []string
			for i := range count {
				c, record := blobRecord(t, fmt.Sprintf("payload-%d", i))
				value, err := lexdata.EncodeCBOR(map[string]any(record))
				if err != nil {
					t.Fatal(err)
				}
				all = append(all, c.String())
				values[c.String()] = value
			}
			sort.Strings(all)
			uris := make(map[string]map[string]bool)
			var records []models.Record
			for i := count - 1; i >= 0; i-- {
				for duplicate := range 2 {
					rkey := fmt.Sprintf("%04d-%d", count-i, duplicate)
					records = append(records, models.Record{Did: account.Did, Nsid: "app.bsky.feed.post", Rkey: rkey, Cid: "x", Value: values[all[i]]})
					if uris[all[i]] == nil {
						uris[all[i]] = make(map[string]bool)
					}
					uris[all[i]]["at://"+account.Did+"/app.bsky.feed.post/"+rkey] = true
				}
			}
			if err := s.db.Client().CreateInBatches(records, 100).Error; err != nil {
				t.Fatal(err)
			}
			present, err := cid.Decode(all[1])
			if err != nil {
				t.Fatal(err)
			}
			foreign, err := cid.Decode(all[0])
			if err != nil {
				t.Fatal(err)
			}
			if err := s.db.Client().Create(&[]models.Blob{{Did: account.Did, Cid: present.Bytes()}, {Did: other.Did, Cid: foreign.Bytes()}}).Error; err != nil {
				t.Fatal(err)
			}
			want := append([]string{all[0]}, all[2:]...)
			var got []string
			cursor := ""
			for page := 0; ; page++ {
				if page > count {
					t.Fatal("pagination did not terminate")
				}
				c, w := newRequestContext("GET", "/xrpc/com.atproto.repo.listMissingBlobs?limit="+limit+"&cursor="+url.QueryEscape(cursor), "", nil)
				c.Set("repo", mustRepoActor(t, s, account.Did))
				if err := s.handleListMissingBlobs(c); err != nil || w.Code != 200 {
					t.Fatalf("list: %d %s %v", w.Code, w.Body.String(), err)
				}
				var response ComAtprotoRepoListMissingBlobsResponse
				if err := json.Unmarshal(w.Body.Bytes(), &response); err != nil {
					t.Fatal(err)
				}
				pageSize := map[string]int{"1": 1, "2": 2, "500": 500, "": 500}[limit]
				if len(response.Blobs) > pageSize {
					t.Fatalf("page exceeds limit: %d > %d", len(response.Blobs), pageSize)
				}
				for _, blob := range response.Blobs {
					got = append(got, blob.Cid)
					if !uris[blob.Cid][blob.RecordUri] {
						t.Fatalf("incorrect record URI: %+v", blob)
					}
				}
				if (response.Cursor == nil) != (len(response.Blobs) == 0) {
					t.Fatalf("a page of %d has cursor %v", len(response.Blobs), response.Cursor)
				}
				if response.Cursor == nil {
					break
				}
				if *response.Cursor <= cursor {
					t.Fatal("cursor did not advance")
				}
				cursor = *response.Cursor
			}
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("missing CIDs: got %v; want %v", got, want)
			}
		})
	}
}

// Clients that migrate an account poll these two. Reading every record for
// them took a second and more on a large account, so they use the index.
func TestBlobCountsDoNotReadRecords(t *testing.T) {
	eachReadServer(t, func(t *testing.T, s *Server, acct *testAccount) {
		attachStatusDID(t, s, acct, acct.Did, "valid")
		publishBlob(t, s, acct, "uploaded", "text/plain")
		missing, record := blobRecord(t, "missing")
		insertTestRecord(t, s, acct.Did, "com.example.file", "missing", map[string]any(record))
		if err := s.db.Exec(t.Context(), "INSERT INTO public_blob_refs (did, nsid, rkey, blob_cid, rev) VALUES (?, 'com.example.file', 'missing', ?, '')", nil, acct.Did, missing.String()).Error; err != nil {
			t.Fatal(err)
		}
		if err := s.db.Exec(t.Context(), "UPDATE records SET value = ? WHERE did = ?", nil, []byte("unreadable"), acct.Did).Error; err != nil {
			t.Fatal(err)
		}

		status := checkAccountStatus(t, s, acct)
		if status.IndexedRecords != 2 || status.ExpectedBlobs != 2 || status.ImportedBlobs != 1 || status.RepoBlocks == 0 {
			t.Errorf("checkAccountStatus: %+v", status)
		}
		session, err := s.createSession(t.Context(), &mustRepoActor(t, s, acct.Did).Repo)
		if err != nil {
			t.Fatal(err)
		}
		list := func(query string) string {
			w := serve(s, http.MethodGet, "/xrpc/com.atproto.repo.listMissingBlobs"+query, "", map[string]string{"Authorization": "Bearer " + session.AccessToken})
			return fmt.Sprint(w.Code, " ", strings.TrimSpace(w.Body.String()))
		}
		c := missing.String()
		if got, want := list(""), `200 {"cursor":"`+c+`","blobs":[{"cid":"`+c+`","recordUri":"at://`+acct.Did+`/com.example.file/missing"}]}`; got != want {
			t.Errorf("listMissingBlobs: %s, want %s", got, want)
		}
		if got, want := list("?cursor="+c), `200 {"blobs":[]}`; got != want {
			t.Errorf("listMissingBlobs after the last: %s, want %s", got, want)
		}
		if got := list("?limit=1001"); !strings.HasPrefix(got, `400 {"error":"InvalidRequest"`) {
			t.Errorf("listMissingBlobs with a limit over 1000: %s", got)
		}
	})
}

func TestListMissingBlobsLookupError(t *testing.T) {
	s := newTestServer(t)
	account := s.createTestAccount(t, "missing.pds.test")
	_, record := blobRecord(t, "missing")
	insertTestRecord(t, s, account.Did, "app.bsky.feed.post", "one", map[string]any(record))
	if err := s.db.Client().Migrator().DropTable(&models.Blob{}); err != nil {
		t.Fatal(err)
	}
	c, w := newRequestContext("GET", "/xrpc/com.atproto.repo.listMissingBlobs", "", nil)
	c.Set("repo", mustRepoActor(t, s, account.Did))
	if err := s.handleListMissingBlobs(c); err != nil {
		t.Fatal(err)
	}
	if w.Code != 500 {
		t.Fatalf("lookup failure: %d %s", w.Code, w.Body.String())
	}
}

// Whatever the page, wherever the blobs that are there lie, the pages together
// have each blob that isn't there once.
func TestListMissingBlobsPages(t *testing.T) {
	eachDatabase(t, func(t *testing.T, _ string, newServer func(*testing.T) *Server) {
		s := newServer(t)
		r := mrand.New(mrand.NewPCG(3, 3))
		var refs []models.PublicBlobRef
		var texts []string
		cids := map[string][]byte{}
		for i := range 450 {
			c, _ := blobRecord(t, fmt.Sprint(i))
			texts, cids[c.String()] = append(texts, c.String()), c.Bytes()
			// Some are in more records than a page has blobs.
			n := 1
			if i%90 == 0 {
				n = 130
			}
			for j := range n {
				refs = append(refs, models.PublicBlobRef{Did: "did:plc:a", Nsid: "com.example.file", Rkey: fmt.Sprint(i, "-", j), BlobCid: c.String(), Rev: fmt.Sprint(9 - j%10)})
			}
		}
		sort.Strings(texts)
		if err := s.db.Client().CreateInBatches(refs, 500).Error; err != nil {
			t.Fatal(err)
		}
		// All there, in a row of more than a batch; none there; and some.
		var blobs []models.Blob
		var want []string
		for i, text := range texts {
			if i < 210 || i >= 330 && r.IntN(2) == 0 {
				blobs = append(blobs, models.Blob{Did: "did:plc:a", Cid: cids[text]})
			} else {
				blobs = append(blobs, models.Blob{Did: "did:plc:b", Cid: cids[text]})
				want = append(want, text)
			}
		}
		if err := s.db.Client().CreateInBatches(blobs, 500).Error; err != nil {
			t.Fatal(err)
		}
		for _, limit := range []int{1, 7, 99, 100, 101, 120, 1000} {
			var got []string
			for cursor := ""; ; cursor = got[len(got)-1] {
				page, err := s.missingBlobs(t.Context(), "did:plc:a", cursor, limit)
				if err != nil {
					t.Fatal(err)
				}
				for _, b := range page {
					got = append(got, b.Cid)
					if n := countRows(t, s, "SELECT COUNT(*) FROM public_blob_refs WHERE blob_cid = ? AND ? = 'at://' || did || '/' || nsid || '/' || rkey AND rev = (SELECT MIN(rev) FROM public_blob_refs WHERE blob_cid = ?)", b.Cid, b.RecordUri, b.Cid); limit == 1000 && n != 1 {
						t.Errorf("%s isn't the first record with %s", b.RecordUri, b.Cid)
					}
				}
				if len(page) == 0 || len(got) > len(want) {
					break
				}
				if left := len(want) - len(got); len(page) != limit && left != 0 {
					t.Errorf("limit %d: a page of %d with %d to come", limit, len(page), left)
				}
			}
			if !slices.Equal(got, want) {
				t.Errorf("limit %d: %d blobs, want %d", limit, len(got), len(want))
			}
		}
	})
}
