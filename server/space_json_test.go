package server

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/haileyok/cocoon/internal/lexdata"
	"github.com/haileyok/cocoon/models"
	"github.com/haileyok/cocoon/space"
	"github.com/jcalabro/atmos/cbor"
)

// TestSpaceAnswers compares the bodies of the space reads with what
// encoding/json writes for the same rows, for odd ones too.
func TestSpaceAnswers(t *testing.T) {
	eachReadServer(t, func(t *testing.T, s *Server, acct *testAccount) {
		var log bytes.Buffer
		s.logger = slog.New(slog.NewTextHandler(&log, nil))
		session, err := s.createSession(t.Context(), &mustRepoActor(t, s, acct.Did).Repo)
		if err != nil {
			t.Fatal(err)
		}
		call := func(method, nsid string, body any, query url.Values) *httptest.ResponseRecorder {
			r := httptest.NewRequest(method, "/xrpc/com.atproto.space."+nsid+"?"+query.Encode(), nil)
			if body != nil {
				b, _ := json.Marshal(body)
				r = httptest.NewRequest(method, "/xrpc/com.atproto.space."+nsid, bytes.NewReader(b))
				r.Header.Set("Content-Type", "application/json")
			}
			r.Header.Set("Authorization", "Bearer "+session.AccessToken)
			w := httptest.NewRecorder()
			s.echo.ServeHTTP(w, r)
			return w
		}
		post := func(nsid string, body map[string]any) {
			t.Helper()
			if w := call("POST", nsid, body, nil); w.Code != 200 {
				t.Fatalf("%s: %d %s", nsid, w.Code, w.Body)
			}
		}
		old := func(v any) string {
			var buf bytes.Buffer
			enc := json.NewEncoder(&buf)
			enc.SetEscapeHTML(false)
			if err := enc.Encode(v); err != nil {
				t.Fatal(err)
			}
			return strings.TrimSuffix(buf.String(), "\n")
		}

		post("createSpace", map[string]any{"spaceType": testSpaceType, "skey": "answers", "policy": memberPolicy(nil)})
		sp := space.Ref{Authority: acct.Did, Type: testSpaceType, Skey: "answers"}.String()
		collections := []string{"com.example.note", "com.example.other"}
		write := func(nsid string, i int, text string) {
			body := map[string]any{"space": sp, "repo": acct.Did, "collection": collections[i%2], "rkey": fmt.Sprintf("r~%d", i)}
			if nsid != "deleteRecord" {
				body["validate"], body["record"] = false, map[string]any{"$type": collections[i%2], "text": text, "n": i}
			}
			post(nsid, body)
		}
		for i := range 8 {
			write("createRecord", i, "<a href=\"x\">&</a> \u2028\n")
		}
		write("putRecord", 2, "again")
		write("putRecord", 3, "again")
		write("deleteRecord", 4, "")
		write("createRecord", 4, "and back")
		write("deleteRecord", 5, "")
		// What an earlier version may have stored.
		float, err := cbor.Marshal(map[string]any{"$type": collections[0], "n": 1.5, "aa": 2.0})
		if err != nil {
			t.Fatal(err)
		}
		for rkey, value := range map[string][]byte{"r~1": float, "r~6": {0xff}, "r~7": {0xa1, 0x61}} {
			if err := s.db.Exec(t.Context(), "UPDATE space_records SET value = ? WHERE rkey = ?", nil, value, rkey).Error; err != nil {
				t.Fatal(err)
			}
		}

		var records []models.SpaceRecord // newest first
		if err := s.db.Client().Order("rkey DESC").Find(&records).Error; err != nil {
			t.Fatal(err)
		}
		var ops []models.SpaceRecordOplog
		if err := s.db.Client().Order("rev, idx").Find(&ops).Error; err != nil {
			t.Fatal(err)
		}
		if len(records) != 7 || len(ops) != 13 {
			t.Fatalf("%d records and %d ops", len(records), len(ops))
		}
		value := func(uri, cid string) ([]byte, bool) {
			for _, r := range records {
				if r.Uri == uri && r.Cid == cid {
					return r.Value, true
				}
			}
			return nil, false
		}
		query := func(more ...any) url.Values {
			q := url.Values{"space": {sp}, "repo": {acct.Did}}
			for i := 0; i < len(more); i += 2 {
				if v := fmt.Sprint(more[i+1]); v != "" {
					q.Set(more[i].(string), v)
				}
			}
			return q
		}
		check := func(nsid string, q url.Values, want any) {
			t.Helper()
			w := call("GET", nsid, nil, q)
			if w.Code != 200 || w.Body.String() != old(want) {
				t.Fatalf("%s %s: %d\n got %s\nwant %s", nsid, q.Encode(), w.Code, w.Body, old(want))
			}
			if h := w.Header(); h.Get("Content-Type") != "application/json; charset=utf-8" || h.Get("ETag") == "" {
				t.Errorf("%s: headers %v", nsid, h)
			}
		}

		for _, r := range records {
			q := query("collection", r.Collection, "rkey", r.Rkey)
			val, err := lexdata.DecodeCBOR(r.Value)
			if err != nil {
				if w := call("GET", "getRecord", nil, q); w.Code != 500 || !strings.Contains(w.Body.String(), "InternalServerError") {
					t.Errorf("getRecord of unreadable %s: %d %s", r.Rkey, w.Code, w.Body)
				}
				continue
			}
			check("getRecord", q, map[string]any{"uri": r.Uri, "cid": r.Cid, "value": val})
		}

		// All but the last cursor is the one of a page of that many.
		for _, collection := range []string{"", collections[0], "com.example.none"} {
			for _, excludeValues := range []bool{false, true} {
				var rows []models.SpaceRecord
				for _, r := range records {
					if collection == "" || r.Collection == collection {
						rows = append(rows, r)
					}
				}
				// They are sorted by uri, so by collection before rkey.
				var sorted []models.SpaceRecord
				for _, c := range []string{collections[1], collections[0]} {
					for _, r := range rows {
						if r.Collection == c {
							sorted = append(sorted, r)
						}
					}
				}
				for from := 0; from <= len(sorted); from++ {
					for limit := 1; limit <= len(sorted)+1; limit++ {
						page := sorted[from:min(from+limit, len(sorted))]
						list := []map[string]any{}
						for _, r := range page {
							m := map[string]any{"collection": r.Collection, "rkey": r.Rkey, "cid": r.Cid}
							if !excludeValues {
								v, err := lexdata.DecodeCBOR(r.Value)
								if err != nil {
									continue
								}
								m["value"] = v
							}
							list = append(list, m)
						}
						want := map[string]any{"records": list}
						if len(page) == limit {
							want["cursor"] = page[len(page)-1].Uri
						}
						cursor := ""
						if from > 0 {
							cursor = sorted[from-1].Uri
						}
						check("listRecords", query("collection", collection, "excludeValues", excludeValues, "limit", limit, "cursor", cursor), want)
					}
				}
			}
		}

		state, err := s.spaceReads(t.Context(), acct.Did).getRepoState(sp)
		if err != nil {
			t.Fatal(err)
		}
		ref, err := toSpaceRef(sp)
		if err != nil {
			t.Fatal(err)
		}
		commit, err := buildCommit(ref, acct.Did, state)
		if err != nil || commit == nil {
			t.Fatal(commit, err)
		}
		check("getLatestCommit", query(), map[string]any{"commit": commit})
		for _, excludeValues := range []bool{false, true} {
			for _, bySince := range []bool{false, true} {
				for from := 0; from <= len(ops); from++ {
					for limit := 1; limit <= len(ops)+1; limit++ {
						page := ops[from:min(from+limit, len(ops))]
						list := []map[string]any{}
						for _, op := range page {
							m := map[string]any{"rev": op.Rev, "collection": op.Collection, "rkey": op.Rkey, "cid": op.Cid, "prev": op.Prev}
							if op.Cid != nil && !excludeValues {
								if b, ok := value(op.Uri, *op.Cid); ok {
									if v, err := lexdata.DecodeCBOR(b); err == nil {
										m["value"] = v
									}
								}
							}
							list = append(list, m)
						}
						want := map[string]any{"ops": list, "commit": commit}
						if len(page) == limit {
							want["cursor"] = fmt.Sprintf("%s/%d", page[len(page)-1].Rev, page[len(page)-1].Idx)
						}
						since, cursor := "", ""
						if from > 0 {
							if bySince {
								since = ops[from-1].Rev
							} else {
								cursor = fmt.Sprintf("%s/%d", ops[from-1].Rev, ops[from-1].Idx)
							}
						}
						check("listRepoOps", query("excludeValues", excludeValues, "limit", limit, "since", since, "cursor", cursor), want)
					}
				}
			}
		}
		for _, warning := range []string{"skipping unreadable space record", "omitting unreadable space oplog value"} {
			if !strings.Contains(log.String(), warning) {
				t.Errorf("the log has no %q", warning)
			}
		}
	})
}
