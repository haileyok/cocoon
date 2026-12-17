package server

import (
	"net/http"
	"strings"
	"testing"

	"github.com/haileyok/cocoon/internal/carutil"
	"github.com/jcalabro/atmos/cbor"
)

func TestGetBlocks(t *testing.T) {
	eachReadServer(t, func(t *testing.T, s *Server, acct *testAccount) {
		for _, text := range []string{"one", "two", "three"} {
			mustApply(t, s, acct.Did, Op{Type: OpTypeCreate, Collection: "app.bsky.feed.post", Record: rmPostRecord(text)})
		}
		var rows []struct{ Cid, Value []byte }
		if err := s.db.Raw(t.Context(), "SELECT cid, value FROM blocks WHERE did = ?", nil, acct.Did).Scan(&rows).Error; err != nil || len(rows) < 5 {
			t.Fatalf("%d blocks, %v", len(rows), err)
		}
		get := func(cids ...string) (int, string) {
			query := "?did=" + acct.Did
			for _, c := range cids {
				query += "&cids=" + c
			}
			w := serve(s, http.MethodGet, "/xrpc/com.atproto.sync.getBlocks"+query, "", nil)
			return w.Code, w.Body.String()
		}
		check := func(t *testing.T) {
			var cids []string
			for _, row := range rows { // one to all, and the last twice
				c, err := cbor.ParseCIDBytes(row.Cid)
				if err != nil {
					t.Fatal(err)
				}
				cids = append(cids, c.String())
				code, body := get(append(cids, c.String())...)
				if code != 200 {
					t.Fatalf("%d cids: %d %s", len(cids), code, body)
				}
				// {"roots": [], "version": 1}. The reader here wants a root.
				body, ok := strings.CutPrefix(body, "\x11\xa2eroots\x80gversion\x01")
				if !ok {
					t.Fatalf("not a CAR without roots: %.40q", body)
				}
				header, err := carutil.Header(c)
				if err != nil {
					t.Fatal(err)
				}
				r, err := carutil.NewReader(strings.NewReader(string(header) + body))
				if err != nil {
					t.Fatal(err)
				}
				for i := range cids {
					b, err := r.Next()
					if err != nil || b.CID.String() != cids[i] || string(b.Data) != string(rows[i].Value) {
						t.Fatalf("block %d of %d: %v %v", i, len(cids), b.CID, err)
					}
				}
				if b, err := r.Next(); err == nil {
					t.Fatalf("extra block %v", b.CID)
				}
			}
			unknown := []string{cbor.ComputeCID(cbor.CodecDagCBOR, []byte("a")).String(), cbor.ComputeCID(cbor.CodecRaw, []byte("b")).String()}
			code, body := get(cids[0], unknown[0], cids[1], unknown[1])
			if want := `{"error":"InvalidRequest","message":"Could not find cids: ` + strings.Join(unknown, ",") + `"}`; code != 400 || strings.TrimSpace(body) != want {
				t.Fatalf("%d %s, want %s", code, body, want)
			}
		}
		check(t)
		if code, body := get(); code != 400 || !strings.Contains(body, `"InvalidRequest"`) {
			t.Fatalf("no cids: %d %s", code, body)
		}

		// The head has no part in it, so a repo that lost its own still serves.
		if err := s.db.Exec(t.Context(), "UPDATE repos SET root = NULL, rev = '' WHERE did = ?", nil, acct.Did).Error; err != nil {
			t.Fatal(err)
		}
		check(t)
	})
}
