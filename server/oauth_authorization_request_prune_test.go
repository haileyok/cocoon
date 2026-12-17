package server

import (
	"context"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
	_ "time/tzdata" // The offset tests need zones on any machine.

	"github.com/Azure/go-autorest/autorest/to"
	"github.com/google/uuid"
	"github.com/haileyok/cocoon/internal/db"
	"github.com/haileyok/cocoon/oauth"
	"github.com/haileyok/cocoon/oauth/constants"
	"github.com/haileyok/cocoon/oauth/provider"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
	gormlogger "gorm.io/gorm/logger"
)

const (
	authorizationCodeIndex      = "idx_oauth_authorization_requests_code"
	authorizationRequestIdIndex = "idx_oauth_authorization_requests_request_id"
)

// authorizationRequestLookup is a query that finds authorization requests
// by code or by request_id, and the index it must use.
type authorizationRequestLookup struct {
	query string
	index string
	// column is the looked-up column; its ? is the first after WHERE.
	column string
}

// authorizationRequestLookups is every lookup of an authorization request by
// code or request_id. TestAuthorizationRequestLookupsListed keeps it in step
// with the server's queries.
var authorizationRequestLookups = []authorizationRequestLookup{
	// The token endpoint's consuming DELETE, and the SELECT and plain DELETE
	// a find before consume uses.
	{"DELETE FROM oauth_authorization_requests WHERE code = ? RETURNING *", authorizationCodeIndex, "code"},
	{"SELECT * FROM oauth_authorization_requests WHERE code = ?", authorizationCodeIndex, "code"},
	{"DELETE FROM oauth_authorization_requests WHERE code = ?", authorizationCodeIndex, "code"},
	// Authorize GET, consent POST and the sign-in page read the request.
	{"SELECT * FROM oauth_authorization_requests WHERE request_id = ?", authorizationRequestIdIndex, "request_id"},
	// Authorize GET extends a request before consent.
	{"UPDATE oauth_authorization_requests SET expires_at = ? WHERE request_id = ? AND sub IS NULL", authorizationRequestIdIndex, "request_id"},
	// Consent POST rejects or accepts it.
	{"DELETE FROM oauth_authorization_requests WHERE request_id = ?", authorizationRequestIdIndex, "request_id"},
	{"UPDATE oauth_authorization_requests SET sub = ?, session_version = ?, code = ?, accepted = ?, ip = ?, expires_at = ? WHERE request_id = ? AND sub IS NULL AND code IS NULL", authorizationRequestIdIndex, "request_id"},
}

// lookupParam is the position of l's looked-up value among its ? params.
func (l authorizationRequestLookup) lookupParam() int {
	return strings.Count(l.query[:strings.Index(l.query, " WHERE ")], "?")
}

// TestAuthorizationRequestLookupsListed fails when a query in this package
// finds authorization requests by code or request_id but is missing from
// authorizationRequestLookups, so the plan tests cover every lookup.
func TestAuthorizationRequestLookupsListed(t *testing.T) {
	listed := map[string]bool{}
	for _, l := range authorizationRequestLookups {
		listed[l.query] = true
	}
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	var found int
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(f, func(n ast.Node) bool {
			lit, ok := n.(*ast.BasicLit)
			if !ok || lit.Kind != token.STRING {
				return true
			}
			q, err := strconv.Unquote(lit.Value)
			if err != nil || !strings.Contains(q, "oauth_authorization_requests") ||
				!(strings.Contains(q, "code = ?") || strings.Contains(q, "request_id = ?")) {
				return true
			}
			found++
			if !listed[q] {
				t.Errorf("%s: %q is not in authorizationRequestLookups", fset.Position(lit.Pos()), q)
			}
			return true
		})
	}
	if found == 0 {
		t.Fatal("found no lookups; is the scan reading the server package?")
	}
}

// setAuthorizationRequestPruneBatch makes prune batches small and back to
// back for one test.
func setAuthorizationRequestPruneBatch(t *testing.T, size int) {
	t.Helper()
	oldSize, oldPause := authorizationRequestPruneBatchSize, authorizationRequestPrunePause
	authorizationRequestPruneBatchSize, authorizationRequestPrunePause = size, 0
	t.Cleanup(func() {
		authorizationRequestPruneBatchSize, authorizationRequestPrunePause = oldSize, oldPause
	})
}

func insertPruneTestRequest(t *testing.T, s *Server, id string, withCode bool, expiresAt time.Time) {
	t.Helper()
	req := provider.OauthAuthorizationRequest{
		RequestId: id,
		ClientId:  "http://localhost",
		ClientAuth: provider.ClientAuth{
			Method: "none",
		},
		Parameters: provider.ParRequest{ResponseType: "code", Scope: "atproto", RedirectURI: "http://127.0.0.1/"},
		ExpiresAt:  expiresAt,
	}
	if withCode {
		req.Sub, req.Code, req.Accepted = to.StringPtr("did:plc:prunetestsubjectxxxxxxx"), to.StringPtr("cod-"+id), to.BoolPtr(true)
	}
	if err := s.db.Create(t.Context(), &req, nil).Error; err != nil {
		t.Fatal(err)
	}
}

func authorizationRequestIDs(t *testing.T, s *Server) []string {
	t.Helper()
	var ids []string
	if err := s.db.Raw(t.Context(), "SELECT request_id FROM oauth_authorization_requests ORDER BY request_id", nil).Scan(&ids).Error; err != nil {
		t.Fatal(err)
	}
	return ids
}

type pruneTestRow struct {
	id        string
	withCode  bool
	expiresAt time.Time
	keep      bool
}

// pruneTestRows covers every state a request can be in, either side of its
// deadline and of the prune delay.
func pruneTestRows(now time.Time) []pruneTestRow {
	rows := []pruneTestRow{
		// Live: none of these may go.
		{"live-par", false, now.Add(constants.ParExpiresIn), true},
		{"live-mid-consent", false, now.Add(time.Second), true},
		{"live-code-issued", true, now.Add(constants.AuthorizationInactivityTimeout), true},
		{"live-code-last-moment", true, now.Add(time.Millisecond), true},
		// Expired, but within the delay: kept, so they read as expired.
		{"grace-code-expired", true, now.Add(-time.Second), true},
		{"grace-par-expired", false, now.Add(-time.Minute), true},
		{"grace-at-cutoff", false, now.Add(-authorizationRequestPruneDelay), true},
		// Expired longer ago than the delay.
		{"old-past-cutoff", false, now.Add(-authorizationRequestPruneDelay - time.Millisecond), false},
		{"old-code-expired", true, now.Add(-authorizationRequestPruneDelay - time.Minute), false},
		{"old-code-expired-hour", true, now.Add(-time.Hour), false},
	}
	for i := range 5 {
		rows = append(rows, pruneTestRow{fmt.Sprintf("old-abandoned-%d", i), false, now.Add(-time.Duration(i+1) * 24 * time.Hour), false})
	}
	return rows
}

func checkPrune(t *testing.T, s *Server, rows []pruneTestRow, now time.Time) {
	t.Helper()
	n, err := s.pruneOauthAuthorizationRequests(t.Context(), now)
	if err != nil {
		t.Fatal(err)
	}
	var want []string
	for _, r := range rows {
		if r.keep {
			want = append(want, r.id)
		}
	}
	slices.Sort(want)
	got := authorizationRequestIDs(t, s)
	if !slices.Equal(got, want) {
		t.Fatalf("after prune, requests = %v, want %v", got, want)
	}
	if n != int64(len(rows)-len(want)) {
		t.Fatalf("pruned %d, want %d", n, len(rows)-len(want))
	}
}

// TestPruneOauthAuthorizationRequests deletes requests only once they have
// been expired for longer than the delay, whether or not a code was issued,
// and keeps every request that can still be used.
func TestPruneOauthAuthorizationRequests(t *testing.T) {
	s := newTestServer(t)
	// Small batches, so the old rows take several.
	setAuthorizationRequestPruneBatch(t, 2)
	now := time.Now()
	rows := pruneTestRows(now)
	for _, r := range rows {
		insertPruneTestRequest(t, s, r.id, r.withCode, r.expiresAt)
	}
	checkPrune(t, s, rows, now)

	// A second sweep has nothing left to do.
	n, err := s.pruneOauthAuthorizationRequests(t.Context(), now)
	if err != nil || n != 0 {
		t.Fatalf("second prune: %d %v", n, err)
	}
}

// offsetChangeCase is a prune run at a different UTC offset than some of
// the requests it finds were written at.
type offsetChangeCase struct {
	name string
	now  time.Time
	rows []offsetChangeRow
}

type offsetChangeRow struct {
	id string
	// expiresAt is in the zone the request was written in.
	expiresAt time.Time
	keep      bool
	// delayedOnSQLite marks an expired request written at an offset that
	// sorts after now's. SQLite deletes it once the text range reaches it,
	// and Postgres at once.
	delayedOnSQLite bool
}

// liveAndExpired is requests that have not expired at now, and requests that
// expired longer ago than the delay.
func liveAndExpired(now time.Time) []offsetChangeRow {
	return []offsetChangeRow{
		{id: "live-last-moment", expiresAt: now.Add(time.Millisecond), keep: true},
		{id: "live-code", expiresAt: now.Add(constants.AuthorizationInactivityTimeout - time.Minute), keep: true},
		{id: "live-par", expiresAt: now.Add(constants.ParExpiresIn), keep: true},
		{id: "expired-recently", expiresAt: now.Add(-authorizationRequestPruneDelay - time.Minute)},
		{id: "expired-days-ago", expiresAt: now.Add(-48 * time.Hour)},
	}
}

// offsetChangeCases are prunes in the minutes after clocks go back, in a
// zone that goes back an hour and in one that goes back two, and after a
// restart in another zone.
func offsetChangeCases(t *testing.T) []offsetChangeCase {
	t.Helper()
	load := func(name string) *time.Location {
		loc, err := time.LoadLocation(name)
		if err != nil {
			t.Fatal(err)
		}
		return loc
	}
	var cases []offsetChangeCase
	for _, fallBack := range []struct {
		zone   string
		change time.Time
		back   time.Duration
	}{
		// 02:00 EDT becomes 01:00 EST.
		{"America/New_York", time.Date(2026, 11, 1, 6, 0, 0, 0, time.UTC), time.Hour},
		// 03:00 +02 becomes 01:00 +00.
		{"Antarctica/Troll", time.Date(2026, 10, 25, 1, 0, 0, 0, time.UTC), 2 * time.Hour},
	} {
		loc := load(fallBack.zone)
		_, before := fallBack.change.Add(-time.Second).In(loc).Zone()
		_, after := fallBack.change.In(loc).Zone()
		if got := time.Duration(before-after) * time.Second; got != fallBack.back {
			t.Fatalf("%s goes back %s at %s, want %s", fallBack.zone, got, fallBack.change, fallBack.back)
		}
		// In these the cutoff is before the change and live deadlines are
		// after it, so the cutoff's text has the earlier offset.
		for _, d := range []time.Duration{-2 * time.Minute, time.Minute, authorizationRequestPruneDelay - time.Minute} {
			now := fallBack.change.Add(d).In(loc)
			cases = append(cases, offsetChangeCase{
				name: fmt.Sprintf("%s, clocks went back %s, change%+dm", fallBack.zone, fallBack.back, int(d/time.Minute)),
				now:  now,
				rows: liveAndExpired(now),
			})
		}
	}

	// A server that restarts in another zone, as when one on Los Angeles
	// time moves to a UTC container, and back.
	la := load("America/Los_Angeles")
	now := time.Date(2026, 12, 17, 20, 0, 0, 0, time.UTC)
	writtenIn := func(loc *time.Location) []offsetChangeRow {
		rows := liveAndExpired(now)
		for i := range rows {
			rows[i].expiresAt = rows[i].expiresAt.In(loc)
		}
		return rows
	}
	toUTC := offsetChangeCase{"written in America/Los_Angeles, pruned in UTC", now, writtenIn(la)}
	toLA := offsetChangeCase{"written in UTC, pruned in America/Los_Angeles", now.In(la), writtenIn(time.UTC)}
	// Written 8 hours ahead of the cutoff's text, this one is deleted when
	// the cutoff's text passes it.
	toLA.rows[slices.IndexFunc(toLA.rows, func(r offsetChangeRow) bool { return r.id == "expired-recently" })].delayedOnSQLite = true
	return append(cases, toUTC, toLA)
}

// checkPruneAcrossOffsets runs every offsetChangeCase on s. No request that
// has not expired may go, whatever offsets it and the prune have.
func checkPruneAcrossOffsets(t *testing.T, s *Server, sqlite bool) {
	t.Helper()
	for _, c := range offsetChangeCases(t) {
		t.Run(c.name, func(t *testing.T) {
			if err := s.db.Exec(t.Context(), "DELETE FROM oauth_authorization_requests", nil).Error; err != nil {
				t.Fatal(err)
			}
			var want []string
			for _, r := range c.rows {
				insertPruneTestRequest(t, s, r.id, false, r.expiresAt)
				if r.keep || r.delayedOnSQLite && sqlite {
					want = append(want, r.id)
				}
			}
			slices.Sort(want)
			n, err := s.pruneOauthAuthorizationRequests(t.Context(), c.now)
			if err != nil {
				t.Fatal(err)
			}
			if got := authorizationRequestIDs(t, s); !slices.Equal(got, want) || n != int64(len(c.rows)-len(want)) {
				t.Fatalf("prune at %s deleted %d and left %v, want %v left", c.now.Format("2006-01-02 15:04:05-07:00"), n, got, want)
			}
		})
	}
}

// TestPruneComparesExpiryExactly checks the prune on SQLite, which stores
// expires_at as text at the offset it was written at, after the offset
// changes.
func TestPruneComparesExpiryExactly(t *testing.T) {
	checkPruneAcrossOffsets(t, newTestServer(t), true)
}

// TestPruneOauthAuthorizationRequestsStopsOnCancel stops between batches
// when its context ends, and keeps what it deleted.
func TestPruneOauthAuthorizationRequestsStopsOnCancel(t *testing.T) {
	s := newTestServer(t)
	setAuthorizationRequestPruneBatch(t, 2)
	authorizationRequestPrunePause = time.Hour
	now := time.Now()
	for i := range 5 {
		insertPruneTestRequest(t, s, fmt.Sprintf("old-%d", i), false, now.Add(-24*time.Hour))
	}
	ctx, cancel := context.WithCancel(t.Context())
	// Cancel once the first batch is gone, while the prune pauses.
	go func() {
		defer cancel()
		for ctx.Err() == nil {
			var n int64
			if err := s.db.Raw(ctx, "SELECT COUNT(*) FROM oauth_authorization_requests", nil).Scan(&n).Error; err == nil && n == 3 {
				return
			}
			time.Sleep(time.Millisecond)
		}
	}()
	n, err := s.pruneOauthAuthorizationRequests(ctx, now)
	if !errors.Is(err, context.Canceled) || n != 2 {
		t.Fatalf("pruned %d with error %v, want 2 and context.Canceled", n, err)
	}
	if got := authorizationRequestIDs(t, s); len(got) != 3 {
		t.Fatalf("remaining requests = %v, want 3", got)
	}
}

// TestPruneKeepsIssuedCodeExchangeable runs the prune through a real sign-in:
// while the user is consenting, and after the code is issued, up to the last
// moment the code can be exchanged. The code must still exchange.
func TestPruneKeepsIssuedCodeExchangeable(t *testing.T) {
	s, account, cookie := manageServer(t)
	attachOauthProvider(t, s)
	auth, exchange := authorizationCodeFixture(t, s, account)
	auth.Parameters.ResponseType = "code"
	auth.Sub, auth.Code, auth.Accepted = nil, nil, nil
	auth.ExpiresAt = time.Now().Add(constants.ParExpiresIn)
	if err := s.db.Create(t.Context(), &auth, nil).Error; err != nil {
		t.Fatal(err)
	}
	prune := func(now time.Time) {
		t.Helper()
		if n, err := s.pruneOauthAuthorizationRequests(t.Context(), now); err != nil || n != 0 {
			t.Fatalf("prune at %s: deleted %d, error %v", now, n, err)
		}
	}

	prune(time.Now())
	w := sameOriginPost(s, cookie, "/oauth/authorize", url.Values{
		"request_uri": {oauth.EncodeRequestUri(auth.RequestId)}, "accept_or_reject": {"accept"},
	})
	if w.Code != 303 {
		t.Fatalf("accept: %d %s", w.Code, w.Body.String())
	}
	location, err := url.Parse(w.Header().Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	exchange.Set("code", location.Query().Get("code"))
	if err := s.db.First(t.Context(), &auth, "request_id = ?", auth.RequestId).Error; err != nil {
		t.Fatal(err)
	}
	if auth.Code == nil || *auth.Code != exchange.Get("code") {
		t.Fatalf("issued code not stored: %+v", auth)
	}

	prune(time.Now())
	prune(auth.ExpiresAt.Add(-time.Millisecond))
	w = httptest.NewRecorder()
	s.echo.ServeHTTP(w, authorizationCodeRequest(t, s, exchange))
	if w.Code != 200 || countOauthTokens(t, s) != 1 {
		t.Fatalf("exchange after prune: %d %s", w.Code, w.Body.String())
	}
}

type queryPlanRow struct {
	ID      int
	Parent  int
	Notused int
	Detail  string
}

func sqliteQueryPlan(t *testing.T, s *Server, query string, args ...any) string {
	t.Helper()
	var plan []queryPlanRow
	if err := s.db.Raw(t.Context(), "EXPLAIN QUERY PLAN "+query, nil, args...).Scan(&plan).Error; err != nil {
		t.Fatal(err)
	}
	var details []string
	for _, row := range plan {
		details = append(details, row.Detail)
	}
	return strings.Join(details, "\n")
}

// searchesIndex reports whether plan searches oauth_authorization_requests
// through index on cond, reading the table or only the index.
func searchesIndex(plan, index, cond string) bool {
	for _, using := range []string{"INDEX", "COVERING INDEX"} {
		if strings.Contains(plan, "SEARCH oauth_authorization_requests USING "+using+" "+index+" ("+cond+")") {
			return true
		}
	}
	return false
}

// fillAuthorizationRequests adds rows shaped like production's: mostly
// abandoned PAR requests without a code, a few with one. ANALYZE then gives
// the planner real statistics.
func fillAuthorizationRequests(t *testing.T, s *Server) {
	t.Helper()
	now := time.Now()
	rows := make([]provider.OauthAuthorizationRequest, 0, 1000)
	for i := range 1000 {
		r := provider.OauthAuthorizationRequest{
			RequestId: fmt.Sprintf("req-fill-%04d", i), ClientId: "http://localhost",
			ClientAuth: provider.ClientAuth{Method: "none"}, ExpiresAt: now.Add(-time.Duration(i) * time.Minute),
		}
		if i%100 == 0 {
			r.Code = to.StringPtr(fmt.Sprintf("cod-fill-%04d", i))
		}
		rows = append(rows, r)
	}
	if err := s.db.Client().WithContext(t.Context()).CreateInBatches(rows, 200).Error; err != nil {
		t.Fatal(err)
	}
	if err := s.db.Exec(t.Context(), "ANALYZE", nil).Error; err != nil {
		t.Fatal(err)
	}
}

// lookupValue is a stored value for l's column in the filled tables.
func (l authorizationRequestLookup) lookupValue(code, requestId string) string {
	if l.column == "code" {
		return code
	}
	return requestId
}

// checkSqliteLookupPlans checks SQLite plans every lookup on its index,
// rather than a scan of every request.
func checkSqliteLookupPlans(t *testing.T, s *Server) {
	t.Helper()
	for _, l := range authorizationRequestLookups {
		args := make([]any, strings.Count(l.query, "?"))
		args[l.lookupParam()] = l.lookupValue("cod-fill-0100", "req-fill-0100")
		plan := sqliteQueryPlan(t, s, l.query, args...)
		if !searchesIndex(plan, l.index, l.column+"=?") {
			t.Errorf("%s\nplan:\n%s", l.query, plan)
		}
	}
}

// TestAuthorizationRequestLookupsUseIndexes checks SQLite plans every lookup
// by code or request_id on its index, and the prune batch on the expires_at
// index.
func TestAuthorizationRequestLookupsUseIndexes(t *testing.T) {
	s := newTestServer(t)
	type indexInfo struct {
		Name    string
		Unique  int
		Partial int
	}
	var indexes []indexInfo
	if err := s.db.Raw(t.Context(), "SELECT name, \"unique\", partial FROM pragma_index_list('oauth_authorization_requests')", nil).Scan(&indexes).Error; err != nil {
		t.Fatal(err)
	}
	for _, want := range []indexInfo{{authorizationCodeIndex, 0, 1}, {authorizationRequestIdIndex, 1, 0}} {
		if !slices.Contains(indexes, want) {
			t.Errorf("no %+v: indexes %+v", want, indexes)
		}
	}
	fillAuthorizationRequests(t, s)
	checkSqliteLookupPlans(t, s)

	query, args := s.pruneAuthorizationRequestsBatch(time.Now(), authorizationRequestPruneBatchSize)
	plan := sqliteQueryPlan(t, s, query, args...)
	t.Logf("prune batch plan:\n%s", plan)
	if !strings.Contains(plan, "SEARCH oauth_authorization_requests USING INTEGER PRIMARY KEY (rowid=?)") ||
		!searchesIndex(plan, "idx_oauth_authorization_requests_expires_at", "expires_at<?") {
		t.Errorf("prune batch plan:\n%s", plan)
	}
	if strings.Contains(plan, "SCAN") || strings.Contains(plan, "TEMP B-TREE") {
		t.Errorf("prune batch scans or sorts:\n%s", plan)
	}
}

// TestMigrateAddsAuthorizationRequestIndexes starts from a database made
// before the indexes, with requests in it. The production migration must add
// them, and running it again must change nothing.
func TestMigrateAddsAuthorizationRequestIndexes(t *testing.T) {
	s := newTestServer(t)
	ctx := t.Context()
	for _, index := range []string{authorizationCodeIndex, authorizationRequestIdIndex} {
		if err := s.db.Exec(ctx, "DROP INDEX IF EXISTS "+index, nil).Error; err != nil {
			t.Fatal(err)
		}
	}
	fillAuthorizationRequests(t, s)
	for i := range 2 {
		if err := s.Migrate(ctx); err != nil {
			t.Fatalf("migration %d: %v", i+1, err)
		}
		for index, want := range map[string]string{
			authorizationCodeIndex:      "CREATE INDEX `" + authorizationCodeIndex + "` ON `oauth_authorization_requests`(`code`) WHERE code IS NOT NULL",
			authorizationRequestIdIndex: "CREATE UNIQUE INDEX `" + authorizationRequestIdIndex + "` ON `oauth_authorization_requests`(`request_id`)",
		} {
			var defs []string
			if err := s.db.Raw(ctx, "SELECT sql FROM sqlite_master WHERE type = 'index' AND name = ?", nil, index).Scan(&defs).Error; err != nil {
				t.Fatal(err)
			}
			if len(defs) != 1 || defs[0] != want {
				t.Errorf("migration %d: %s definitions %q, want %q", i+1, index, defs, want)
			}
		}
	}
	checkSqliteLookupPlans(t, s)
}

// authorizationRequestIndexes is every index on oauth_authorization_requests.
// AutoMigrate creates them in this order, the order of the model's fields.
var authorizationRequestIndexes = []string{
	"idx_oauth_authorization_requests_deleted_at",
	"idx_oauth_authorization_requests_client_id",
	"idx_oauth_authorization_requests_expires_at",
	authorizationCodeIndex,
	authorizationRequestIdIndex,
}

// checkDuplicateRequestIdMigration checks a migration of a table holding two
// requests with one request_id and none of its indexes. The unique
// request_id index can't be created and the migration says so, but every
// other index must be.
func checkDuplicateRequestIdMigration(t *testing.T, err error, indexes []string) {
	t.Helper()
	t.Logf("migration error: %v", err)
	if err == nil || !strings.Contains(err.Error(), authorizationRequestIdIndex) && !strings.Contains(strings.ToLower(err.Error()), "unique") {
		t.Errorf("migration error = %v, want the unique index to fail", err)
	}
	want := authorizationRequestIndexes[:len(authorizationRequestIndexes)-1]
	if !slices.Equal(indexes, want) {
		t.Errorf("after the migration, indexes = %v, want %v", indexes, want)
	}
}

// TestMigrateWithDuplicateRequestId runs the production migration on a
// SQLite table holding a duplicate request_id.
func TestMigrateWithDuplicateRequestId(t *testing.T) {
	s := newTestServer(t)
	ctx := t.Context()
	for _, index := range authorizationRequestIndexes {
		if err := s.db.Exec(ctx, "DROP INDEX "+index, nil).Error; err != nil {
			t.Fatal(err)
		}
	}
	fillAuthorizationRequests(t, s)
	insertPruneTestRequest(t, s, "req-fill-0001", true, time.Now())
	err := s.Migrate(ctx)
	var indexes []string
	if err := s.db.Raw(ctx, "SELECT name FROM pragma_index_list('oauth_authorization_requests') WHERE origin = 'c'", nil).Scan(&indexes).Error; err != nil {
		t.Fatal(err)
	}
	slices.SortFunc(indexes, func(a, b string) int {
		return slices.Index(authorizationRequestIndexes, a) - slices.Index(authorizationRequestIndexes, b)
	})
	checkDuplicateRequestIdMigration(t, err, indexes)
	plan := sqliteQueryPlan(t, s, "SELECT * FROM oauth_authorization_requests WHERE code = ?", "cod-fill-0100")
	if !searchesIndex(plan, authorizationCodeIndex, "code=?") {
		t.Errorf("code lookup after the migration:\n%s", plan)
	}
}

// postgresTestDB opens a fresh schema in the disposable database named by
// COCOON_TEST_POSTGRES_URL, and drops it when the test ends.
func postgresTestDB(t *testing.T) *gorm.DB {
	t.Helper()
	dsn := os.Getenv("COCOON_TEST_POSTGRES_URL")
	if dsn == "" {
		t.Skip("set COCOON_TEST_POSTGRES_URL to a disposable PostgreSQL database")
	}
	cfg, err := pgx.ParseConfig(dsn)
	if err != nil {
		t.Fatal("invalid COCOON_TEST_POSTGRES_URL") // Do not print credentials.
	}
	admin := stdlib.OpenDB(*cfg)
	t.Cleanup(func() { _ = admin.Close() })
	schema := "cocoon_authreq_" + strings.ReplaceAll(uuid.New().String(), "-", "")
	quoted := pgx.Identifier{schema}.Sanitize()
	if _, err := admin.ExecContext(t.Context(), "CREATE SCHEMA "+quoted); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := admin.ExecContext(context.Background(), "DROP SCHEMA "+quoted+" CASCADE"); err != nil {
			t.Errorf("drop test schema: %v", err)
		}
	})
	cfg.RuntimeParams["search_path"] = quoted
	pool := stdlib.OpenDB(*cfg)
	t.Cleanup(func() { _ = pool.Close() })
	pg, err := gorm.Open(postgres.New(postgres.Config{Conn: pool}), &gorm.Config{Logger: gormlogger.Default.LogMode(gormlogger.Silent)})
	if err != nil {
		t.Fatal(err)
	}
	var current string
	if err := pg.Raw("SELECT current_schema()").Scan(&current).Error; err != nil || current != schema {
		t.Fatalf("test schema not selected: %q %v", current, err)
	}
	return pg
}

// TestAuthorizationRequestIndexesPostgres checks the migration, every lookup
// by code or request_id, and the prune on Postgres.
func TestAuthorizationRequestIndexesPostgres(t *testing.T) {
	pg := postgresTestDB(t)
	if err := pg.AutoMigrate(&provider.OauthAuthorizationRequest{}); err != nil {
		t.Fatal(err)
	}
	// Rows shaped like production's.
	if err := pg.Exec(`INSERT INTO oauth_authorization_requests (request_id, client_id, client_auth, parameters, expires_at, code)
		SELECT 'req-fill-' || g, 'http://localhost', '{}', '{}', now() - g * interval '1 minute',
		CASE WHEN g % 100 = 0 THEN 'cod-fill-' || g END
		FROM generate_series(1, 20000) g`).Error; err != nil {
		t.Fatal(err)
	}
	// A table from before the indexes: the migration adds them to it, and
	// running it again changes nothing.
	for _, index := range []string{authorizationCodeIndex, authorizationRequestIdIndex} {
		if err := pg.Exec("DROP INDEX IF EXISTS " + index).Error; err != nil {
			t.Fatal(err)
		}
	}
	for i := range 2 {
		if err := pg.AutoMigrate(&provider.OauthAuthorizationRequest{}); err != nil {
			t.Fatalf("migration %d: %v", i+1, err)
		}
	}
	for index, want := range map[string][2]string{
		authorizationCodeIndex:      {"CREATE INDEX ", " USING btree (code) WHERE (code IS NOT NULL)"},
		authorizationRequestIdIndex: {"CREATE UNIQUE INDEX ", " USING btree (request_id)"},
	} {
		var defs []string
		if err := pg.Raw("SELECT indexdef FROM pg_indexes WHERE schemaname = current_schema() AND indexname = ?", index).Scan(&defs).Error; err != nil {
			t.Fatal(err)
		}
		if len(defs) != 1 || !strings.HasPrefix(defs[0], want[0]) || !strings.HasSuffix(defs[0], want[1]) {
			t.Errorf("%s definitions %q", index, defs)
		}
	}
	if err := pg.Exec("ANALYZE oauth_authorization_requests").Error; err != nil {
		t.Fatal(err)
	}

	sqlDB, err := pg.DB()
	if err != nil {
		t.Fatal(err)
	}
	// plan plans l as a prepared statement under plan_cache_mode mode: a
	// custom plan for the looked-up value, or the generic plan a cached
	// statement may switch to.
	plan := func(l authorizationRequestLookup, mode string) string {
		t.Helper()
		conn, err := sqlDB.Conn(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		query := l.query
		args := make([]string, strings.Count(query, "?"))
		for i := range args {
			query = strings.Replace(query, "?", fmt.Sprintf("$%d", i+1), 1)
			args[i] = "NULL"
		}
		args[l.lookupParam()] = "'" + l.lookupValue("cod-fill-100", "req-fill-100") + "'"
		var lines []string
		for _, stmt := range []string{
			"SET plan_cache_mode = " + mode,
			"PREPARE authreq_lookup AS " + query,
			"EXPLAIN EXECUTE authreq_lookup(" + strings.Join(args, ", ") + ")",
			"DEALLOCATE authreq_lookup",
			"RESET plan_cache_mode",
		} {
			rows, err := conn.QueryContext(t.Context(), stmt)
			if err != nil {
				t.Fatalf("%s: %v", stmt, err)
			}
			for rows.Next() {
				var line string
				if err := rows.Scan(&line); err != nil {
					t.Fatal(err)
				}
				lines = append(lines, line)
			}
			if err := rows.Err(); err != nil {
				t.Fatal(err)
			}
			rows.Close()
		}
		return strings.Join(lines, "\n")
	}
	for _, l := range authorizationRequestLookups {
		for _, mode := range []string{"force_custom_plan", "force_generic_plan"} {
			if p := plan(l, mode); !strings.Contains(p, "Index Scan using "+l.index) || strings.Contains(p, "Seq Scan") {
				t.Errorf("%s (%s)\nplan:\n%s", l.query, mode, p)
			}
		}
	}
	s := &Server{db: db.NewDB(pg)}
	query, args := s.pruneAuthorizationRequestsBatch(time.Now(), authorizationRequestPruneBatchSize)
	if query != pruneAuthorizationRequestsBatchSQL {
		t.Fatalf("prune batch on Postgres: %s", query)
	}
	var prunePlan []string
	if err := pg.Raw("EXPLAIN "+query, args...).Scan(&prunePlan).Error; err != nil {
		t.Fatal(err)
	}
	t.Logf("prune batch plan:\n%s", strings.Join(prunePlan, "\n"))

	// The prune's SQL runs on Postgres and keeps live requests.
	if err := pg.Exec("DELETE FROM oauth_authorization_requests").Error; err != nil {
		t.Fatal(err)
	}
	setAuthorizationRequestPruneBatch(t, 2)
	now := time.Now()
	rows := pruneTestRows(now)
	for _, r := range rows {
		insertPruneTestRequest(t, s, r.id, r.withCode, r.expiresAt)
	}
	checkPrune(t, s, rows, now)
	// Postgres compares timestamptz values exactly, at any offset.
	checkPruneAcrossOffsets(t, s, false)
}

// TestMigrateWithDuplicateRequestIdPostgres migrates a Postgres table holding
// a duplicate request_id.
func TestMigrateWithDuplicateRequestIdPostgres(t *testing.T) {
	pg := postgresTestDB(t)
	if err := pg.AutoMigrate(&provider.OauthAuthorizationRequest{}); err != nil {
		t.Fatal(err)
	}
	for _, index := range authorizationRequestIndexes {
		if err := pg.Exec("DROP INDEX " + index).Error; err != nil {
			t.Fatal(err)
		}
	}
	if err := pg.Exec(`INSERT INTO oauth_authorization_requests (request_id, client_id, client_auth, parameters, expires_at, code)
		VALUES ('req-dup', 'http://localhost', '{}', '{}', now(), NULL), ('req-dup', 'http://localhost', '{}', '{}', now(), 'cod-dup')`).Error; err != nil {
		t.Fatal(err)
	}
	err := pg.AutoMigrate(&provider.OauthAuthorizationRequest{})
	var indexes []string
	if err := pg.Raw(`SELECT i.relname FROM pg_index x JOIN pg_class i ON i.oid = x.indexrelid
		WHERE x.indrelid = 'oauth_authorization_requests'::regclass AND NOT x.indisprimary`).Scan(&indexes).Error; err != nil {
		t.Fatal(err)
	}
	slices.SortFunc(indexes, func(a, b string) int {
		return slices.Index(authorizationRequestIndexes, a) - slices.Index(authorizationRequestIndexes, b)
	})
	checkDuplicateRequestIdMigration(t, err, indexes)
}
