package server

import (
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/haileyok/cocoon/models"
	"gorm.io/gorm"
)

// TestReadAccount fills every field of an account, also those added later, and
// compares with what gorm reads. Then the same with NULL wherever one can be.
func TestReadAccount(t *testing.T) {
	eachReadServer(t, func(t *testing.T, s *Server, _ *testAccount) {
		check := func(name string, want models.RepoActor) {
			t.Helper()
			var old models.RepoActor
			if err := s.db.Raw(t.Context(), "SELECT r.*, a.* FROM repos r LEFT JOIN actors a ON r.did = a.did WHERE r.did = ?", nil, want.Repo.Did).Scan(&old).Error; err != nil {
				t.Fatal(err)
			}
			session := models.Session{ID: name, Did: want.Repo.Did, SessionVersion: want.SessionVersion, Scope: accessScope, CreatedAt: time.Now(), ExpiresAt: time.Now()}
			if err := s.db.Create(t.Context(), &session, nil).Error; err != nil {
				t.Fatal(err)
			}
			byDid, err1 := s.getRepoActorByDid(t.Context(), want.Repo.Did)
			byEmail, err2 := s.getRepoActorByEmail(t.Context(), strings.ToUpper(want.Email))
			bySession, err3 := s.sessionAccount(t.Context(), &sessionClaims{Did: want.Repo.Did, SessionID: name})
			if err := errors.Join(err1, err2, err3); err != nil {
				t.Fatal(err)
			}
			// The same with whether there is an authenticator, without and with one.
			accounts := map[string]*models.RepoActor{"did": byDid, "email": byEmail, "session": bySession}
			for _, has := range []bool{false, true} {
				if has {
					s.addTOTP(t, want.Repo.Did)
				}
				byDid, err1 := s.readAccount(t.Context(), authenticatorByDidQuery, want.Repo.Did)
				bySession, err2 := s.readSessionAccount(t.Context(), authenticatorBySessionQuery, &sessionClaims{Did: want.Repo.Did, SessionID: name})
				if err := errors.Join(err1, err2); err != nil {
					t.Fatal(err)
				}
				for how, got := range map[string]*models.RepoActor{"did": byDid, "session": bySession} {
					if got.HasAuthenticator == nil || *got.HasAuthenticator != has {
						t.Errorf("%s, by %s: HasAuthenticator is %s, want %v", name, how, plainValue(reflect.ValueOf(got.HasAuthenticator)), has)
					}
					accounts[fmt.Sprint(how, ", with an authenticator: ", has)] = got
				}
			}
			for how, got := range accounts {
				g, o := reflect.ValueOf(*got), reflect.ValueOf(old)
				for _, part := range []string{"Repo", "Actor"} {
					gp, op := g.FieldByName(part), o.FieldByName(part)
					for i := range gp.NumField() {
						if x, y := plainValue(gp.Field(i)), plainValue(op.Field(i)); x != y {
							t.Errorf("%s, by %s: %s.%s is %s, and gorm reads %s", name, how, part, gp.Type().Field(i).Name, x, y)
						}
					}
				}
			}
			// The session is over once the account has another version.
			if err := s.db.Exec(t.Context(), "UPDATE repos SET session_version = session_version + 1 WHERE did = ?", nil, want.Repo.Did).Error; err != nil {
				t.Fatal(err)
			}
			if _, err := s.sessionAccount(t.Context(), &sessionClaims{Did: want.Repo.Did, SessionID: name}); !errors.Is(err, errSessionEnded) {
				t.Errorf("%s: an ended session: %v", name, err)
			}
		}

		var full models.RepoActor
		n := 0
		for _, part := range []any{&full.Repo, &full.Actor} {
			v := reflect.ValueOf(part).Elem()
			for i := range v.NumField() {
				n++
				fillValue(t, v.Field(i), n)
			}
		}
		full.Repo.Did, full.Actor.Did = "did:plc:full", "did:plc:full"
		full.Email = "full@test.invalid"
		if err := errors.Join(s.db.Create(t.Context(), &full.Repo, nil).Error, s.db.Create(t.Context(), &full.Actor, nil).Error); err != nil {
			t.Fatal(err)
		}
		check("every field", full)

		empty := models.Repo{Did: "did:plc:empty", Email: "empty@test.invalid"}
		if err := s.db.Create(t.Context(), &empty, nil).Error; err != nil {
			t.Fatal(err)
		}
		if err := s.db.Exec(t.Context(), "UPDATE repos SET created_at = NULL, password = NULL, rev = NULL, since_floor = NULL, deactivated = NULL, two_factor_type = NULL WHERE did = ?", nil, empty.Did).Error; err != nil {
			t.Fatal(err)
		}
		check("no handle, and NULLs", models.RepoActor{Repo: empty})

		for _, err := range []error{
			func() error { _, err := s.getRepoActorByDid(t.Context(), "did:plc:nobody"); return err }(),
			func() error { _, err := s.getRepoActorByEmail(t.Context(), "nobody@test.invalid"); return err }(),
		} {
			if !errors.Is(err, gorm.ErrRecordNotFound) {
				t.Errorf("no account: %v", err)
			}
		}
	})
}

// plainValue shows a field so that equal values look the same: what a pointer
// points to, times with their zone, and whether a slice is nil.
func plainValue(v reflect.Value) string {
	if v.Kind() == reflect.Pointer {
		if v.IsNil() {
			return "nil"
		}
		return "&" + plainValue(v.Elem())
	}
	switch x := v.Interface().(type) {
	case time.Time:
		return x.Format(time.RFC3339Nano)
	case []byte:
		return fmt.Sprintf("%q %v", x, x == nil)
	}
	return fmt.Sprintf("%#v", v.Interface())
}

// fillValue gives a field a value that no other one has.
func fillValue(t *testing.T, v reflect.Value, n int) {
	switch v.Kind() {
	case reflect.Pointer:
		v.Set(reflect.New(v.Type().Elem()))
		fillValue(t, v.Elem(), n)
		return
	case reflect.String:
		v.SetString(fmt.Sprintf("text %d", n))
		return
	case reflect.Bool:
		v.SetBool(true)
		return
	case reflect.Int, reflect.Int64:
		v.SetInt(int64(n))
		return
	}
	switch v.Interface().(type) {
	case []byte:
		v.SetBytes(fmt.Appendf(nil, "bytes %d \x00\xff", n))
	case time.Time:
		v.Set(reflect.ValueOf(time.Date(2026, 12, 17, 1, 2, n, n*1000_000, time.UTC)))
	default:
		t.Fatalf("no value for a %s", v.Type())
	}
}
