package server

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-playground/validator"
	"github.com/haileyok/cocoon/internal/db"
	"github.com/haileyok/cocoon/internal/helpers"
	"github.com/haileyok/cocoon/internal/password"
	"github.com/haileyok/cocoon/internal/sigmemo"
	"github.com/haileyok/cocoon/models"
	"github.com/haileyok/cocoon/oauth/provider"
	"github.com/haileyok/cocoon/sqlite_blockstore"
	"github.com/jcalabro/atmos"
	"github.com/jcalabro/atmos/cbor"
	atcrypto "github.com/jcalabro/atmos/crypto"
	"github.com/labstack/echo/v4"
	"golang.org/x/crypto/bcrypt"
	"gorm.io/gorm"
	gormlogger "gorm.io/gorm/logger"
)

const (
	testHostname = "pds.test"
	testDid      = "did:web:pds.test"
)

// testServerHooks holds, by test name, a function newTestServer runs on the
// migrated database of each server it builds in that test's subtests.
var testServerHooks sync.Map

func init() {
	password.LowerCostInTests()
	// A server can be anywhere, and what it sends must not show it. Set before
	// any goroutine reads the clock.
	time.Local = time.FixedZone("elsewhere", 3*60*60)
}

// onSubtestServers runs hook on the database of every server newTestServer
// builds in t's subtests, until t ends.
func onSubtestServers(t *testing.T, hook func(*testing.T, *gorm.DB)) {
	t.Helper()
	testServerHooks.Store(t.Name(), hook)
	t.Cleanup(func() { testServerHooks.Delete(t.Name()) })
}

// newTestServer builds a minimal, white-box *Server backed by a fresh on-disk
// SQLite database (the same driver and migrations as production). Only the
// fields exercised by auth/session/handler code paths are populated. Network
// collaborators (plcClient, passport, oauthProvider, mail) are left nil; a test
// that exercises a path needing one must set it explicitly.
func newTestServer(t *testing.T) *Server {
	t.Helper()

	dbPath := filepath.Join(t.TempDir(), "cocoon-test.db")
	gdb, err := gorm.Open(SQLiteDialector(dbPath, false), &gorm.Config{
		Logger: gormlogger.Default.LogMode(gormlogger.Silent),
	})
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	gdb.Exec("PRAGMA journal_mode=WAL")

	dbw := db.NewDB(gdb)
	if err := dbw.AutoMigrate(
		&models.Actor{},
		&models.Repo{},
		&models.PendingSignup{},
		&models.AccountDeletion{},
		&models.UnfinishedImport{},
		&models.Lexicon{},
		&models.InviteCode{},
		&models.InviteCodeUse{},
		&models.Takedown{},
		&models.Session{},
		&models.SessionRefreshToken{},
		&models.AppPassword{},
		&models.Token{},
		&models.RefreshToken{},
		&models.Block{},
		&models.RecentBlocks{},
		&models.RepeatedRecord{},
		&models.Record{},
		&models.PublicBlobRef{},
		&models.PublicBlobIndex{},
		&models.Blob{},
		&models.BlobPart{},
		&models.ReservedKey{},
		&models.TwoFactorCredential{},
		&models.TwoFactorBackupCode{},
		&provider.OauthToken{},
		&provider.OauthUsedRefreshToken{},
		&provider.OauthAuthorizationRequest{},
		&models.EventRecord{},
	); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	if err := migrateBacklinks(gdb, slog.Default()); err != nil {
		t.Fatalf("migrate backlinks: %v", err)
	}
	if err := migrateSpaceTables(gdb, slog.Default()); err != nil {
		t.Fatalf("migrate spaces: %v", err)
	}
	testServerHooks.Range(func(name, hook any) bool {
		if strings.HasPrefix(t.Name(), name.(string)+"/") {
			hook.(func(*testing.T, *gorm.DB))(t, gdb)
		}
		return true
	})

	t.Cleanup(func() {
		if sqlDB, err := gdb.DB(); err == nil {
			_ = sqlDB.Close()
		}
	})

	pkey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate signing key: %v", err)
	}

	publicJwk, publicKid, err := derivePublicJWK(pkey, "")
	if err != nil {
		t.Fatalf("derive public jwk: %v", err)
	}
	mac, err := newSessionMAC(pkey)
	if err != nil {
		t.Fatal(err)
	}

	return &Server{
		evtpersister:   &DbPersister{Db: gdb},
		db:             dbw,
		logger:         slog.New(slog.NewTextHandler(io.Discard, nil)),
		privateKey:     pkey,
		publicJwk:      publicJwk,
		publicKid:      publicKid,
		sessionMAC:     mac,
		sessionSigs:    sigmemo.New(1 << 20),
		refreshSigs:    sigmemo.New(1 << 20),
		credentialSigs: sigmemo.New(1 << 20),
		requestSigs:    sigmemo.New(1 << 20),
		config: &config{
			Version:          "test",
			Did:              testDid,
			Hostname:         testHostname,
			AdminPassword:    "admin-test-password",
			SessionCookieKey: "cocoon-test-session",
			RequireInvite:    false,
		},
	}
}

// newTestValidator mirrors the custom validator registered in New() so that
// handlers calling e.Validate behave identically under test.
func newTestValidator() *CustomValidator {
	vdtor := validator.New()
	vdtor.RegisterValidation("atproto-handle", func(fl validator.FieldLevel) bool {
		_, err := atmos.ParseHandle(fl.Field().String())
		return err == nil
	})
	vdtor.RegisterValidation("atproto-did", func(fl validator.FieldLevel) bool {
		_, err := atmos.ParseDID(fl.Field().String())
		return err == nil
	})
	vdtor.RegisterValidation("atproto-rkey", func(fl validator.FieldLevel) bool {
		_, err := atmos.ParseRecordKey(fl.Field().String())
		return err == nil
	})
	vdtor.RegisterValidation("atproto-nsid", func(fl validator.FieldLevel) bool {
		_, err := atmos.ParseNSID(fl.Field().String())
		return err == nil
	})
	return &CustomValidator{validator: vdtor}
}

// newRequestContext builds an echo.Context for a single request, wiring the
// shared validator. headers are applied to the request; body may be empty.
func newRequestContext(method, target, body string, headers map[string]string) (echo.Context, *httptest.ResponseRecorder) {
	var rdr io.Reader
	if body != "" {
		rdr = strings.NewReader(body)
	}
	req := httptest.NewRequest(method, target, rdr)
	if body != "" {
		req.Header.Set(echo.HeaderContentType, echo.MIMEApplicationJSON)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	e := echo.New()
	e.Validator = newTestValidator()
	return e.NewContext(req, rec), rec
}

// testAccount describes a Repo+Actor inserted by createTestAccount.
type testAccount struct {
	Did        string
	Handle     string
	Email      string
	Password   string
	SigningKey []byte // raw secp256k1 (k256) private key bytes
	KemKey     []byte // raw P-256 private key bytes of the #atproto_kem key
}

// createTestAccount inserts a Repo and Actor with a known password and a fresh
// k256 signing key, returning its descriptor for use in token/auth tests.
func (s *Server) createTestAccount(t *testing.T, handle string) *testAccount {
	t.Helper()
	ctx := context.Background()

	k, err := atcrypto.GenerateK256()
	if err != nil {
		t.Fatalf("generate k256 key: %v", err)
	}

	kem, err := atcrypto.GenerateP256()
	if err != nil {
		t.Fatalf("generate p256 key: %v", err)
	}

	did := "did:plc:" + strings.ToLower(helpers.RandomVarchar(24))
	if _, err := atmos.ParseDID(did); err != nil {
		t.Fatalf("generated did did not parse: %v", err)
	}

	const password = "correct-horse-battery-staple"
	hashed, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.MinCost)
	if err != nil {
		t.Fatalf("hash password: %v", err)
	}

	repo := models.Repo{
		Did:           did,
		CreatedAt:     time.Now(),
		Email:         handle + "@test.invalid",
		Password:      string(hashed),
		SigningKey:    k.Bytes(),
		KemKey:        kem.Bytes(),
		TwoFactorType: models.TwoFactorTypeNone,
	}
	if err := s.db.Create(ctx, &repo, nil).Error; err != nil {
		t.Fatalf("insert repo: %v", err)
	}

	actor := models.Actor{Did: did, Handle: handle}
	if err := s.db.Create(ctx, &actor, nil).Error; err != nil {
		t.Fatalf("insert actor: %v", err)
	}

	return &testAccount{
		Did:        did,
		Handle:     handle,
		Email:      repo.Email,
		Password:   password,
		SigningKey: k.Bytes(),
		KemKey:     kem.Bytes(),
	}
}

// TestHarnessSmoke proves the harness wiring: CGO SQLite opens, migrations run,
// and an inserted account round-trips through the production query helper.
func TestHarnessSmoke(t *testing.T) {
	s := newTestServer(t)
	acct := s.createTestAccount(t, "alice.pds.test")

	got, err := s.getRepoActorByDid(context.Background(), acct.Did)
	if err != nil {
		t.Fatalf("getRepoActorByDid: %v", err)
	}
	if got.Actor.Handle != acct.Handle {
		t.Fatalf("handle = %q, want %q", got.Actor.Handle, acct.Handle)
	}
	if got.Repo.Email != acct.Email {
		t.Fatalf("email = %q, want %q", got.Repo.Email, acct.Email)
	}
}

// TestRequestContextValidatorWired confirms e.Validate runs the custom validator.
func TestRequestContextValidatorWired(t *testing.T) {
	c, _ := newRequestContext(http.MethodPost, "/", `{}`, nil)

	var req struct {
		Name string `json:"name" validate:"required"`
	}
	if err := c.Bind(&req); err != nil {
		t.Fatalf("bind: %v", err)
	}
	if err := c.Validate(req); err == nil {
		t.Fatal("expected validation error for an empty name")
	}
}

// initializeGenesisRepo gives an account a test stored by itself the empty
// repo that signing up gives it.
func (s *Server) initializeGenesisRepo(ctx context.Context, did string, signingKey []byte) (cbor.CID, string, error) {
	genesis, err := newGenesisRepo(did, signingKey)
	if err != nil {
		return cbor.CID{}, "", err
	}
	if err := sqlite_blockstore.New(ctx, did, s.db).PutMany(genesis.blocks); err != nil {
		return cbor.CID{}, "", err
	}
	return genesis.root, genesis.rev, s.UpdateRepo(ctx, did, genesis.root, genesis.rev)
}

// registerSpacesMigration and consumeInviteCode outside a transaction.
func (s *Server) registerSpacesMigration(ctx context.Context, did string, deactivated bool) error {
	return registerSpacesMigration(ctx, s.db, did, deactivated)
}

func (s *Server) consumeInviteCode(ctx context.Context, code string) (bool, error) {
	return consumeInviteCode(ctx, s.db, code, "did:plc:"+code)
}

// watched returns gdb, whose callbacks then see every query: db.ReadAll would go
// past them. A test that registers one for queries has to use it, or it may
// find nothing because there was nothing to see.
func watched(gdb *gorm.DB) *gorm.DB {
	if pool, ok := gdb.Statement.ConnPool.(*db.SQLitePool); ok {
		pool.ReadThroughDriver()
	}
	return gdb
}

// UpdateRepo sets the head of a repo whose blocks the test has stored.
func (s *Server) UpdateRepo(ctx context.Context, did string, root cbor.CID, rev string) error {
	return s.db.Exec(ctx, "UPDATE repos SET root = ?, rev = ? WHERE did = ?", nil, root.Bytes(), rev, did).Error
}
