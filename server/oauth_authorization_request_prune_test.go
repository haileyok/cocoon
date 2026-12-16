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
		{"grace-code-expired-hour", true, now.Add(-time.Hour), true},
		{"grace-at-cutoff", false, now.Add(-authorizationRequestPruneDelay), true},
		// Expired longer ago than the delay.
		{"old-past-cutoff", false, now.Add(-authorizationRequestPruneDelay - time.Millisecond), false},
		{"old-code-expired", true, now.Add(-authorizationRequestPruneDelay - time.Minute), false},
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

// TestPruneKeepsLiveRequestWhenClocksGoBack runs the prune in the hour after
// a DST change sets local clocks back, on a server in that zone. SQLite
// compares the stored local times as text, so a request that expires just
// after the change sorts before a cutoff just before it.
func TestPruneKeepsLiveRequestWhenClocksGoBack(t *testing.T) {
	ny, err := time.LoadLocation("America/New_York")
	if err != nil {
		t.Skipf("no time zone data: %v", err)
	}
	// 2026-11-01 06:00Z: 02:00 EDT becomes 01:00 EST.
	change := time.Date(2026, 11, 1, 6, 0, 0, 0, time.UTC)
	for _, after := range []time.Duration{-2 * time.Minute, time.Minute, 30 * time.Minute, time.Hour - time.Minute} {
		t.Run(after.String(), func(t *testing.T) {
			s := newTestServer(t)
			now := change.Add(after).In(ny)
			insertPruneTestRequest(t, s, "live", true, now.Add(4*time.Minute))
			insertPruneTestRequest(t, s, "expired-before-change", false, change.Add(-authorizationRequestPruneDelay-time.Hour).In(ny))
			n, err := s.pruneOauthAuthorizationRequests(t.Context(), now)
			if err != nil {
				t.Fatal(err)
			}
			if got := authorizationRequestIDs(t, s); n != 1 || !slices.Equal(got, []string{"live"}) {
				t.Fatalf("pruned %d, left %v; want 1 pruned, [live] left", n, got)
			}
		})
	}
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

	plan := sqliteQueryPlan(t, s, pruneAuthorizationRequestsBatchSQL, time.Now(), authorizationRequestPruneBatchSize)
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
	var prunePlan []string
	if err := pg.Raw("EXPLAIN "+pruneAuthorizationRequestsBatchSQL, time.Now(), authorizationRequestPruneBatchSize).Scan(&prunePlan).Error; err != nil {
		t.Fatal(err)
	}
	t.Logf("prune batch plan:\n%s", strings.Join(prunePlan, "\n"))

	// The prune's SQL runs on Postgres and keeps live requests.
	s := &Server{db: db.NewDB(pg)}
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
}
