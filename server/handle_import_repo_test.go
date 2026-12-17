package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/haileyok/cocoon/internal/helpers"
	"github.com/haileyok/cocoon/internal/repomodel"
	"github.com/haileyok/cocoon/models"
	"github.com/labstack/echo/v4"
	"gitlab.com/yawning/secp256k1-voi/secec"
)

// importRepo reads the request body with io.ReadAll. Without a size cap, an
// authenticated user can stream an arbitrarily large body and balloon the
// process heap. The uploadBlob endpoint caps uploads at 100 MB; importRepo
// must enforce the same cap and reject oversized bodies without buffering
// them.

// importRepoMaxBodyBytes is defined in handle_import_repo.go (100 MB).

func callImportRepo(t *testing.T, s *Server, acct *testAccount, body io.Reader) (int, string) {
	t.Helper()
	c, rec := newRequestContext(http.MethodPost, "/xrpc/com.atproto.repo.importRepo", "", map[string]string{"content-type": "application/vnd.ipld.car"})
	c.Request().Body = io.NopCloser(body)
	c.Request().ContentLength = -1
	repo, err := s.getRepoActorByDid(context.Background(), acct.Did)
	if err != nil {
		t.Fatalf("getRepoActorByDid: %v", err)
	}
	c.Set("repo", repo)
	if err := s.handleRepoImportRepo(c); err != nil {
		t.Fatalf("handler returned error: %v", err)
	}
	return rec.Code, rec.Body.String()
}

// TestImportRepoRejectsOversizedBody: a body exceeding the import cap must be
// rejected with 413. The body is larger than the cap (cap + 1 MiB of 'A's), so
// a handler that reads it unboundedly would buffer past the limit; the cap
// must cut it off first.
func TestImportRepoRejectsOversizedBody(t *testing.T) {
	s := newTestServer(t)
	acct := s.createTestAccount(t, "alice.pds.test")

	oversized := io.LimitReader(newInfiniteReader(), importRepoMaxBodyBytes+(1<<20))
	code, _ := callImportRepo(t, s, acct, oversized)
	if code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 for oversized import body, got %d", code)
	}
}

// TestImportRepoAcceptsSmallBody: a tiny (invalid CAR but size-in-bounds) body
// must not trip the size cap — it should fail for CAR reasons, not 413.
func TestImportRepoAcceptsSmallBody(t *testing.T) {
	s := newTestServer(t)
	acct := s.createTestAccount(t, "alice.pds.test")

	code, _ := callImportRepo(t, s, acct, strings.NewReader("not a car"))
	if code == http.StatusRequestEntityTooLarge {
		t.Fatalf("small body unexpectedly rejected with 413, got %d", code)
	}
}

// infiniteReader produces an endless stream of bytes without holding them in
// memory, so an unbounded handler would never finish reading.
type infiniteReader struct{}

func newInfiniteReader() *infiniteReader { return &infiniteReader{} }

func (i *infiniteReader) Read(p []byte) (int, error) {
	for j := range p {
		p[j] = 0x41
	}
	return len(p), nil
}

var (
	_ = bytes.MinRead
	_ = errors.Is
	_ = helpers.InputError
	_ = models.TwoFactorTypeNone
	_ = echo.MIMEOctetStream
)

// The stored blocks must be exactly what the new head reaches. The CAR's own
// commit is replaced by one signed here, and a CAR may carry blocks nothing
// names; both used to be stored for good, and served by getRepo and
// getBlocks.
func TestImportRepoStoresOnlyReachableBlocks(t *testing.T) {
	s := newTestServer(t)
	s.repoman = NewRepoMan(s)
	acct := s.createTestAccount(t, "alice.pds.test")
	key, err := secec.NewPrivateKey(acct.SigningKey)
	if err != nil {
		t.Fatal(err)
	}

	record := repomodel.EncodeCBOR(map[string]any{"$type": "com.example.thing", "n": int64(1)})
	records := map[string]repomodel.CID{"com.example.thing/a": repomodel.SumCID(record)}
	root, nodes := repomodel.BuildTree(records)
	head, commit, err := repomodel.SignCommit(acct.Did, repomodel.TID(uint64(time.Now().UnixMicro()), 0), root, key)
	if err != nil {
		t.Fatal(err)
	}
	stray := repomodel.EncodeCBOR(map[string]any{"stray": true})
	blocks := []repomodel.Block{
		{CID: head, Data: commit}, {CID: root, Data: nodes[root]},
		{CID: records["com.example.thing/a"], Data: record}, {CID: repomodel.SumCID(stray), Data: stray},
	}
	if code, body := callImportRepo(t, s, acct, bytes.NewReader(repomodel.WriteCAR([]repomodel.CID{head}, blocks))); code != http.StatusOK {
		t.Fatalf("import: %d %s", code, body)
	}

	var rows []models.Block
	if err := s.db.Client().Find(&rows, "did = ?", acct.Did).Error; err != nil {
		t.Fatal(err)
	}
	stored := repomodel.Blocks{}
	for _, row := range rows {
		stored[repomodel.CID(row.Cid)] = row.Value
	}
	repo, err := s.getRepoActorByDid(context.Background(), acct.Did)
	if err != nil {
		t.Fatal(err)
	}
	if _, got, err := repomodel.VerifyRepo(stored, repomodel.CID(repo.Root), key.PublicKey()); err != nil || !maps.Equal(got, records) {
		t.Fatalf("stored repo: %v, records %v", err, got)
	}
}

// What is wrong with the request, or with the roots of its CAR, is told in the
// reference's words.
func TestImportRepoAnswers(t *testing.T) {
	s := newRoutedTestServer(t)
	account := s.createTestAccount(t, "alice.test")
	repo, err := s.getRepoActorByDid(t.Context(), account.Did)
	if err != nil {
		t.Fatal(err)
	}
	session, err := s.createSession(t.Context(), &repo.Repo)
	if err != nil {
		t.Fatal(err)
	}
	block := repomodel.EncodeCBOR(map[string]any{"n": int64(1)})
	root := repomodel.SumCID(block)
	twoRoots := repomodel.WriteCAR([]repomodel.CID{root, root}, []repomodel.Block{{CID: root, Data: block}})
	const car = "application/vnd.ipld.car"
	for _, tc := range []struct {
		name, contentType string
		body              []byte
		want              string
	}{
		{"nothing", "", nil, "A request body is expected but none was provided"},
		{"no content type", "", twoRoots, "Request encoding (Content-Type) required but not provided"},
		{"another content type", "application/json", twoRoots, "Wrong request encoding (Content-Type): application/json"},
		{"two roots", car, twoRoots, "expected one root"},
		{"no root", car, []byte("\x11\xa2eroots\x80gversion\x01"), "expected one root"},
	} {
		r := httptest.NewRequest(http.MethodPost, "/xrpc/com.atproto.repo.importRepo", bytes.NewReader(tc.body))
		r.Header.Set("Authorization", "Bearer "+session.AccessToken)
		if tc.contentType != "" {
			r.Header.Set("Content-Type", tc.contentType)
		}
		w := httptest.NewRecorder()
		s.echo.ServeHTTP(w, r)
		var got authAnswer
		if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
			t.Fatal(err)
		}
		if want := (authAnswer{0, "InvalidRequest", tc.want}); w.Code != 400 || got != want {
			t.Errorf("%s:\n got %d %v\nwant 400 %v", tc.name, w.Code, got, want)
		}
	}
}
