package server

import (
	"bytes"
	"context"
	"fmt"
	"reflect"
	"strings"
	"time"

	"github.com/haileyok/cocoon/internal/sqliteread"
	"github.com/haileyok/cocoon/models"
	"gorm.io/gorm"
	"gorm.io/gorm/schema"
)

// Every request with a session reads its account. gorm takes most of the time
// that takes to find out which column goes to which of 40 fields, so it is found
// out once here.

// accountField is where a column of an account goes in models.RepoActor.
type accountField struct {
	index []int // for reflect.Value.FieldByIndex
	set   func(field any, rows *sqliteread.Rows)
}

// accountColumns are all columns of repos, as r, and actors, as a. An account
// without a row in actors has no handle.
var accountColumns, accountFields = func() (string, []accountField) {
	var names []string
	var fields []accountField
	add := func(alias string, model any) {
		typ := reflect.TypeOf(model)
		embedded, _ := reflect.TypeFor[models.RepoActor]().FieldByName(typ.Name())
		for i := range typ.NumField() {
			f := typ.Field(i)
			column := schema.ParseTagSetting(f.Tag.Get("gorm"), ";")["COLUMN"]
			if column == "" {
				column = schema.NamingStrategy{}.ColumnName("", f.Name)
			}
			names = append(names, alias+"."+column)
			fields = append(fields, accountField{index: append([]int{embedded.Index[0]}, i), set: accountSetter(f.Type)})
		}
	}
	add("r", models.Repo{})
	add("a", models.Actor{})
	return strings.Join(names, ", "), fields
}()

// accountSetter returns what puts a column into a field, given its address.
func accountSetter(t reflect.Type) func(any, *sqliteread.Rows) {
	switch t {
	case reflect.TypeFor[string]():
		return func(f any, r *sqliteread.Rows) { *f.(*string) = r.String() }
	case reflect.TypeFor[*string]():
		return func(f any, r *sqliteread.Rows) { *f.(**string) = r.StringPtr() }
	case reflect.TypeFor[[]byte]():
		return func(f any, r *sqliteread.Rows) { *f.(*[]byte) = bytes.Clone(r.Bytes()) }
	case reflect.TypeFor[bool]():
		return func(f any, r *sqliteread.Rows) { *f.(*bool) = r.Bool() }
	case reflect.TypeFor[int]():
		return func(f any, r *sqliteread.Rows) { *f.(*int) = int(r.Int()) }
	case reflect.TypeFor[int64]():
		return func(f any, r *sqliteread.Rows) { *f.(*int64) = r.Int() }
	case reflect.TypeFor[time.Time]():
		return func(f any, r *sqliteread.Rows) { *f.(*time.Time) = r.Time() }
	case reflect.TypeFor[*time.Time]():
		return func(f any, r *sqliteread.Rows) { *f.(**time.Time) = r.TimePtr() }
	case reflect.TypeFor[models.TwoFactorType]():
		return func(f any, r *sqliteread.Rows) { *f.(*models.TwoFactorType) = models.TwoFactorType(r.String()) }
	}
	panic(fmt.Sprintf("no way to read a column into a %s", t)) // a new field's, when the program starts
}

// accountQuery is a query for one account.
type accountQuery struct {
	query         *sqliteread.Query
	authenticator bool // for HasAuthenticator too
}

// accountsFrom returns the query for the account that from finds, as r and a.
func accountsFrom(from string) accountQuery {
	return accountQuery{query: sqliteread.NewQuery("SELECT " + accountColumns + " FROM " + from)}
}

// authenticatorAndAccountsFrom is accountsFrom where hasSecondFactor is asked nearly every time.
// That needs no query of its own then, and the account's costs hardly more.
func authenticatorAndAccountsFrom(from string) accountQuery {
	return accountQuery{sqliteread.NewQuery("SELECT EXISTS (SELECT 1 FROM two_factor_credentials WHERE did = r.did), " + accountColumns + " FROM " + from), true}
}

// readAccount returns the account of the one row that q returns, or
// gorm.ErrRecordNotFound.
func (s *Server) readAccount(ctx context.Context, q accountQuery, args ...any) (*models.RepoActor, error) {
	rows, err := s.db.ReadAll(ctx, q.query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	if !rows.Next() {
		return nil, gorm.ErrRecordNotFound
	}
	acct := new(models.RepoActor)
	if q.authenticator {
		has := rows.Bool()
		acct.HasAuthenticator = &has
	}
	v := reflect.ValueOf(acct).Elem()
	for _, f := range accountFields {
		f.set(v.FieldByIndex(f.index).Addr().Interface(), rows)
	}
	return acct, nil
}

// storedAccount is getRepoActorByDid for the offline commands. They may run
// before a server of this version has added the newest columns, and don't need
// them.
func (s *Server) storedAccount(ctx context.Context, did string) (*models.RepoActor, error) {
	var acct models.RepoActor
	r := s.db.Raw(ctx, "SELECT r.*, a.* FROM repos r LEFT JOIN actors a ON a.did = r.did WHERE r.did = ?", nil, did).Scan(&acct)
	if r.Error == nil && r.RowsAffected == 0 {
		return nil, gorm.ErrRecordNotFound
	}
	return &acct, r.Error
}

const (
	accountByDid     = "repos r LEFT JOIN actors a ON a.did = r.did WHERE r.did = ?"
	accountByEmail   = "repos r LEFT JOIN actors a ON a.did = r.did WHERE r.email = ?"
	accountBySession = `sessions s
		JOIN repos r ON r.did = s.did AND r.session_version = s.session_version
		LEFT JOIN actors a ON a.did = r.did
		WHERE s.id = ? AND s.did = ?`
)

var (
	accountByDidQuery     = accountsFrom(accountByDid)
	accountByEmailQuery   = accountsFrom(accountByEmail)
	accountBySessionQuery = accountsFrom(accountBySession)

	// For getSession and refreshSession.
	authenticatorByDidQuery     = authenticatorAndAccountsFrom(accountByDid)
	authenticatorBySessionQuery = authenticatorAndAccountsFrom(accountBySession)
)
