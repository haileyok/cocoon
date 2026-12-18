package server

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	"gorm.io/gorm"
)

// authorizationRequestStatementsNotRun are the statements on
// oauth_authorization_requests in the module's code that no flow in
// TestAuthorizationRequestStatementsChecked runs, and why each may go
// unchecked there.
var authorizationRequestStatementsNotRun = map[string]string{
	pruneAuthorizationRequestsBatchSQL:                       "the prune on Postgres; TestAuthorizationRequestIndexesPostgres plans and runs it",
	"DELETE FROM oauth_authorization_requests WHERE sub = ?": "account deletion, takedown and password reset, which find an account's requests by sub, not by code or request_id",
	"idx_oauth_authorization_requests_client_id":             "an index that goes at the start",
	"idx_oauth_authorization_requests_deleted_at":            "an index that goes at the start",
}

// capturedStatement is a statement on oauth_authorization_requests that
// server code ran, with the arguments of its first run.
type capturedStatement struct {
	sql     string
	vars    []any
	callers []string
}

// statementRecorder collects the statements on oauth_authorization_requests
// that server code runs, from gorm callbacks.
type statementRecorder struct {
	mu    sync.Mutex
	order []string
	stmts map[string]*capturedStatement
}

// record is a gorm callback. It runs after each statement, and records the
// statement if it names the table and server code issued it.
func (r *statementRecorder) record(tx *gorm.DB) {
	sql := tx.Statement.SQL.String()
	if !strings.Contains(strings.ToLower(sql), "oauth_authorization_requests") {
		return
	}
	caller, fromServer := statementCaller()
	if !fromServer {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	c := r.stmts[sql]
	if c == nil {
		c = &capturedStatement{sql: sql, vars: slices.Clone(tx.Statement.Vars)}
		r.stmts[sql] = c
		r.order = append(r.order, sql)
	}
	if !slices.Contains(c.callers, caller) {
		c.callers = append(c.callers, caller)
	}
}

// register adds r's callback to every kind of statement gorm runs on gdb.
func (r *statementRecorder) register(t *testing.T, gdb *gorm.DB) {
	t.Helper()
	const name = "test:authorization_request_statements"
	cb := watched(gdb).Callback()
	for _, err := range []error{
		cb.Create().After("gorm:create").Register(name, r.record),
		cb.Query().After("gorm:query").Register(name, r.record),
		cb.Update().After("gorm:update").Register(name, r.record),
		cb.Delete().After("gorm:delete").Register(name, r.record),
		cb.Row().After("gorm:row").Register(name, r.record),
		cb.Raw().After("gorm:raw").Register(name, r.record),
	} {
		if err != nil {
			t.Fatal(err)
		}
	}
}

// statementCaller is the file and line that issued the statement a gorm
// callback is running for: the first frame past gorm and the db wrapper. It
// reports false when that is a test.
func statementCaller() (string, bool) {
	pcs := make([]uintptr, 64)
	frames := runtime.CallersFrames(pcs[:runtime.Callers(2, pcs)])
	inGorm := false
	for {
		f, more := frames.Next()
		isGorm := strings.HasPrefix(f.Function, "gorm.io/") || strings.HasPrefix(f.Function, "github.com/haileyok/cocoon/internal/db.")
		if inGorm && !isGorm {
			return fmt.Sprintf("%s:%d", filepath.Base(f.File), f.Line), !strings.HasSuffix(f.File, "_test.go")
		}
		inGorm = inGorm || isGorm
		if !more {
			return "", false
		}
	}
}

// moduleStatementStrings is every string constant in the module's non-test
// Go files that names oauth_authorization_requests, and where each is.
// Literals joined with + count as one string. Struct tags, such as the
// model's index names, are not statements and are skipped.
func moduleStatementStrings(t *testing.T) map[string][]string {
	t.Helper()
	const root = ".." // This test runs in server/, in the module's root.
	if _, err := os.Stat(filepath.Join(root, "go.mod")); err != nil {
		t.Fatal(err)
	}
	var join func(ast.Expr) (string, bool)
	join = func(e ast.Expr) (string, bool) {
		switch e := e.(type) {
		case *ast.BasicLit:
			if e.Kind != token.STRING {
				return "", false
			}
			s, err := strconv.Unquote(e.Value)
			return s, err == nil
		case *ast.ParenExpr:
			return join(e.X)
		case *ast.BinaryExpr:
			x, okX := join(e.X)
			y, okY := join(e.Y)
			return x + y, e.Op == token.ADD && okX && okY
		}
		return "", false
	}
	fset := token.NewFileSet()
	found := map[string][]string{}
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if path == root {
				return nil
			}
			if name := d.Name(); strings.HasPrefix(name, ".") || name == "testdata" || name == "vendor" {
				return filepath.SkipDir
			}
			// Another module, such as compat.
			if _, err := os.Stat(filepath.Join(path, "go.mod")); err == nil {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		f, err := parser.ParseFile(fset, path, nil, 0)
		if err != nil {
			return err
		}
		tags := map[ast.Node]bool{}
		ast.Inspect(f, func(n ast.Node) bool {
			if field, ok := n.(*ast.Field); ok && field.Tag != nil {
				tags[field.Tag] = true
			}
			return true
		})
		ast.Inspect(f, func(n ast.Node) bool {
			e, ok := n.(ast.Expr)
			if !ok || tags[n] {
				return !tags[n]
			}
			s, ok := join(e)
			if !ok {
				return true
			}
			if strings.Contains(strings.ToLower(s), "oauth_authorization_requests") {
				pos := fset.Position(e.Pos())
				found[s] = append(found[s], fmt.Sprintf("%s:%d", strings.TrimPrefix(filepath.ToSlash(pos.Filename), "../"), pos.Line))
			}
			return false
		})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(found) == 0 {
		t.Fatal("found no statements; is the scan reading the module?")
	}
	return found
}

// TestAuthorizationRequestStatementsChecked runs the OAuth flow tests,
// records every statement server code runs on oauth_authorization_requests,
// and checks each. It must be in authorizationRequestLookups, so the
// Postgres plan test covers it, and SQLite must plan it on an index rather
// than read every request. Every listed lookup must have run, and every
// statement on the table in the module's code must have run or be in
// authorizationRequestStatementsNotRun.
func TestAuthorizationRequestStatementsChecked(t *testing.T) {
	rec := &statementRecorder{stmts: map[string]*capturedStatement{}}
	onSubtestServers(t, rec.register)
	for _, flow := range []struct {
		name string
		test func(*testing.T)
	}{
		{"pushed request", TestParStoredRequest},
		{"authorize page and account actions", TestAuthorizeAccountActionsKeepOAuthRequest},
		{"sign-in page", TestSigninWithSecondFactorKeepsOAuthRequest},
		{"reject", TestAuthorizeRejectRedirectsToAppWithAccessDenied},
		{"accept", TestAuthorizeAcceptRenewsCodeExpiry},
		{"code exchange", TestOauthCodeExchangeSingleUse},
		{"prune, accept and exchange", TestPruneKeepsIssuedCodeExchangeable},
	} {
		t.Run(flow.name, flow.test)
	}
	if t.Failed() {
		t.FailNow()
	}

	known := map[string]bool{pruneAuthorizationRequestsBatchSQLite: true}
	for _, l := range authorizationRequestLookups {
		known[l.query] = true
	}
	s := newTestServer(t)
	fillAuthorizationRequests(t, s)
	for _, sql := range rec.order {
		c := rec.stmts[sql]
		where := strings.Join(c.callers, ", ")
		t.Logf("%s: %s", where, sql)
		if sql == addAuthorizationRequestSQL {
			continue // It finds none.
		}
		if !known[sql] {
			t.Errorf("%s ran %q, which is not in authorizationRequestLookups", where, sql)
		}
		plan := sqliteQueryPlan(t, s, sql, c.vars...)
		if !strings.Contains(plan, "SEARCH oauth_authorization_requests USING ") || strings.Contains(plan, "SCAN oauth_authorization_requests") {
			t.Errorf("%s ran %q, which reads every request:\n%s", where, sql, plan)
		}
	}
	for _, l := range authorizationRequestLookups {
		if rec.stmts[l.query] == nil {
			t.Errorf("%q is in authorizationRequestLookups, but no flow ran it", l.query)
		}
	}

	inCode := moduleStatementStrings(t)
	for sql, where := range inCode {
		if why := authorizationRequestStatementsNotRun[sql]; why != "" {
			t.Logf("not run, %s: %s (%s)", strings.Join(where, ", "), sql, why)
		}
		if rec.stmts[sql] == nil && authorizationRequestStatementsNotRun[sql] == "" {
			t.Errorf("%s: %q names oauth_authorization_requests, but no flow ran it", strings.Join(where, ", "), sql)
		}
	}
	for sql := range authorizationRequestStatementsNotRun {
		if _, ok := inCode[sql]; !ok {
			t.Errorf("%q is in authorizationRequestStatementsNotRun, but the module's code no longer has it", sql)
		}
	}
}
