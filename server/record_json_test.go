package server

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/haileyok/cocoon/internal/lexdata"
	"github.com/haileyok/cocoon/models"
	"github.com/jcalabro/atmos/cbor"
	"github.com/labstack/echo/v4"
)

type ComAtprotoRepoGetRecordResponse struct {
	Uri   string         `json:"uri"`
	Cid   string         `json:"cid"`
	Value map[string]any `json:"value"`
}

type ComAtprotoRepoListRecordsResponse struct {
	Cursor  *string                               `json:"cursor,omitempty"`
	Records []ComAtprotoRepoListRecordsRecordItem `json:"records"`
}

type ComAtprotoRepoListRecordsRecordItem struct {
	Uri   string         `json:"uri"`
	Cid   string         `json:"cid"`
	Value map[string]any `json:"value"`
}

// TestRecordAnswers compares the bodies of getRecord and listRecords with what
// encoding/json writes for the same records, for odd ones too.
func TestRecordAnswers(t *testing.T) {
	const coll = "x.y.record"
	eachReadServer(t, func(t *testing.T, s *Server, acct *testAccount) {
		var log bytes.Buffer
		s.logger = slog.New(slog.NewTextHandler(&log, nil))
		link := cbor.ComputeCID(cbor.CodecRaw, []byte("x"))
		encode := func(v any) []byte {
			b, err := cbor.Marshal(v)
			if err != nil {
				t.Fatal(err)
			}
			return b
		}
		values := [][]byte{
			encode(map[string]any{"$type": coll, "text": "plain"}),
			encode(map[string]any{"$type": coll, "b": int64(1), "aa": "<a href=\"x\">&</a> \u2028\n"}),
			encode(map[string]any{"$type": coll, "n": 1.5, "m": 1e21, "whole": 3.0}),
			{0xff}, // unreadable, in the middle
			encode(map[string]any{"$type": coll, "img": map[string]any{"cid": link.String(), "mimeType": "image/png"}}),
			encode(map[string]any{"$type": coll, "img": map[string]any{"$type": "blob", "ref": link, "mimeType": "a/<b>", "size": int64(5)}, "l": link, "by": []byte("b")}),
			encode(map[string]any{}),
			{0xa1, 0x61}, // unreadable, the last in both directions after reversing
		}
		var rows []models.Record
		for i, v := range values {
			r := models.Record{Did: acct.Did, CreatedAt: "2026-12-17T00:00:00.000Z", Nsid: coll, Rkey: fmt.Sprintf("r~%d", i), Cid: link.String(), Value: v}
			if err := s.db.Create(t.Context(), &r, nil).Error; err != nil {
				t.Fatal(err)
			}
			rows = append(rows, r)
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
		get := func(h echo.HandlerFunc, path string, q url.Values) *httptest.ResponseRecorder {
			t.Helper()
			e, rec := newRequestContext(http.MethodGet, path+"?"+q.Encode(), "", nil)
			if err := h(e); err != nil {
				t.Fatal(err)
			}
			return rec
		}

		for _, r := range rows {
			rec := get(s.handleRepoGetRecord, "/xrpc/com.atproto.repo.getRecord", url.Values{"repo": {acct.Did}, "collection": {coll}, "rkey": {r.Rkey}})
			val, err := lexdata.DecodeStoredRecord(r.Value)
			if err != nil {
				if rec.Code != http.StatusInternalServerError || !strings.Contains(log.String(), "stored record is unreadable") {
					t.Errorf("%s is unreadable: answered %d %s, logged %s", r.Rkey, rec.Code, rec.Body, &log)
				}
				log.Reset()
				continue
			}
			want := old(ComAtprotoRepoGetRecordResponse{Uri: "at://" + r.Did + "/" + coll + "/" + r.Rkey, Cid: r.Cid, Value: val})
			if rec.Code != 200 || rec.Body.String() != want {
				t.Errorf("%s: %d\n got %s\nwant %s", r.Rkey, rec.Code, rec.Body, want)
			}
			if h := rec.Header(); h.Get("Content-Type") != "application/json; charset=utf-8" || h.Get("ETag") == "" || h.Get("Content-Length") != fmt.Sprint(len(want)) {
				t.Errorf("%s: headers %v", r.Rkey, h)
			}
		}

		for _, reverse := range []bool{false, true} {
			for limit := 1; limit <= len(rows)+1; limit++ {
				for from := -1; from < len(rows); from++ { // the cursor: none, or a row's
					q := url.Values{"repo": {acct.Did}, "collection": {coll}, "limit": {fmt.Sprint(limit)}, "reverse": {fmt.Sprint(reverse)}}
					if from >= 0 {
						q.Set("cursor", rows[from].Rkey)
					}
					want := ComAtprotoRepoListRecordsResponse{Records: []ComAtprotoRepoListRecordsRecordItem{}}
					n := 0
					for i := range rows {
						if !reverse {
							i = len(rows) - 1 - i
						}
						if from >= 0 && (reverse && i <= from || !reverse && i >= from) || n == limit {
							continue
						}
						n++
						r := rows[i]
						want.Cursor = &r.Rkey
						if val, err := lexdata.DecodeStoredRecord(r.Value); err == nil {
							want.Records = append(want.Records, ComAtprotoRepoListRecordsRecordItem{Uri: "at://" + r.Did + "/" + coll + "/" + r.Rkey, Cid: r.Cid, Value: val})
						}
					}
					rec := get(s.handleListRecords, "/xrpc/com.atproto.repo.listRecords", q)
					if rec.Code != 200 || rec.Body.String() != old(want) {
						t.Fatalf("%s: %d\n got %s\nwant %s", q.Encode(), rec.Code, rec.Body, old(want))
					}
				}
			}
		}
		if !strings.Contains(log.String(), "skipping unreadable stored record") {
			t.Error("skipped records without a word in the log")
		}
	})
}
