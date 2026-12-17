package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/haileyok/cocoon/internal/db"
)

// TestReadsSeeWrites: what an answer said was written, deleted or taken down is
// so in every read after it, with many writers at once. The reads have other
// connections than the writes (db.ReadAll).
func TestReadsSeeWrites(t *testing.T) {
	eachReadServer(t, func(t *testing.T, s *Server, first *testAccount) {
		const writers, rounds = 16, 12
		accts := []*testAccount{first}
		for i := range writers - 1 {
			acct := s.createTestAccount(t, fmt.Sprintf("writer%d.pds.test", i))
			s.seedGenesisRepo(t, acct.Did, acct.SigningKey)
			accts = append(accts, acct)
		}
		var wg sync.WaitGroup
		for _, acct := range accts {
			session, err := s.createSession(t.Context(), &mustRepoActor(t, s, acct.Did).Repo)
			if err != nil {
				t.Fatal(err)
			}
			wg.Go(func() {
				const coll = "x.y.record"
				// call returns the body of a 200.
				call := func(r *http.Request) string {
					w := httptest.NewRecorder()
					s.echo.ServeHTTP(w, r)
					if w.Code != 200 {
						t.Errorf("%s: %d %s", r.URL, w.Code, w.Body)
					}
					return w.Body.String()
				}
				write := func(method string, body map[string]any) (cid, rev string) {
					body["collection"], body["rkey"] = coll, "r"
					var out struct {
						Cid    string
						Commit struct{ Rev string }
					}
					if err := json.Unmarshal([]byte(call(repoSwapRequest(t, acct.Did, session.AccessToken, method, body))), &out); err != nil {
						t.Errorf("%s: %v", method, err)
					}
					return out.Cid, out.Commit.Rev
				}
				takedown := func(cid string, applied bool) {
					r := httptest.NewRequest("POST", "/xrpc/com.atproto.admin.updateSubjectStatus", strings.NewReader(fmt.Sprintf(
						`{"subject":{"$type":"com.atproto.repo.strongRef","uri":"at://%s/%s/r","cid":"%s"},"takedown":{"applied":%v}}`, acct.Did, coll, cid, applied)))
					r.Header.Set("Content-Type", "application/json")
					r.SetBasicAuth("admin", s.config.AdminPassword)
					call(r)
				}
				get := func(method, query string) string {
					w := httptest.NewRecorder()
					s.echo.ServeHTTP(w, httptest.NewRequest("GET", "/xrpc/com.atproto."+method+"?"+query, nil))
					return w.Body.String()
				}
				// check wants the record with this text and CID, or none if cid is "".
				check := func(when, cid, text string) {
					one := get("repo.getRecord", "repo="+acct.Did+"&collection="+coll+"&rkey=r")
					byHandle := get("repo.getRecord", "repo="+acct.Handle+"&collection="+coll+"&rkey=r")
					list := get("repo.listRecords", "repo="+acct.Did+"&collection="+coll)
					record := fmt.Sprintf(`{"uri":"at://%s/%s/r","cid":"%s","value":{"$type":"%s","text":"%s"}}`, acct.Did, coll, cid, coll, text)
					wantList := `{"cursor":"r","records":[` + record + `]}`
					if cid == "" {
						record = `{"error":"RecordNotFound","message":"Could not locate record: at://` + acct.Did + `/` + coll + `/r"}`
						wantList = `{"records":[]}`
					}
					if one != record || byHandle != record {
						t.Errorf("%s: getRecord\n got %s\n and %s\nwant %s", when, one, byHandle, record)
					}
					if list != wantList {
						t.Errorf("%s: listRecords\n got %s\nwant %s", when, list, wantList)
					}
				}
				for i := range rounds {
					text := fmt.Sprintf("%s %d", acct.Handle, i)
					cid, rev := write("createRecord", map[string]any{"record": map[string]any{"$type": coll, "text": text}})
					check("created", cid, text)
					if got := get("sync.getLatestCommit", "did="+acct.Did); !strings.Contains(got, `"rev":"`+rev+`"`) {
						t.Errorf("getLatestCommit after the commit %s: %s", rev, got)
					}
					cid, _ = write("putRecord", map[string]any{"record": map[string]any{"$type": coll, "text": text + " again"}})
					check("put", cid, text+" again")
					takedown(cid, true)
					check("taken down", "", "")
					takedown(cid, false)
					check("no longer taken down", cid, text+" again")
					write("deleteRecord", map[string]any{})
					check("deleted", "", "")
				}
			})
		}
		wg.Wait()
	})
}

// TestReadsHaveOwnConnections: without this, the tests of the reads would test
// only the way through the driver.
func TestReadsHaveOwnConnections(t *testing.T) {
	s := newTestServer(t)
	pool, ok := s.db.Client().Statement.ConnPool.(*db.SQLitePool)
	if !ok {
		t.Fatalf("the tests' database is a %T", s.db.Client().Statement.ConnPool)
	}
	acct := s.createTestAccount(t, "alice.pds.test")
	if _, err := s.getServedRepo(t.Context(), acct.Did); err != nil {
		t.Fatal(err)
	}
	if !pool.HasReader() {
		t.Error("getServedRepo went through the driver")
	}
}
