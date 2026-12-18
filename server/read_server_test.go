package server

import (
	"log/slog"
	"testing"

	"github.com/haileyok/cocoon/internal/db"
	"github.com/haileyok/cocoon/models"
	"github.com/haileyok/cocoon/oauth/provider"
	"github.com/labstack/echo/v4"
)

// eachReadServer runs fn on SQLite and, if COCOON_TEST_POSTGRES_URL is set, on
// Postgres: with every route, and an account with an empty repo.
func eachReadServer(t *testing.T, fn func(t *testing.T, s *Server, acct *testAccount)) {
	t.Helper()
	for _, backend := range []string{"sqlite", "postgres"} {
		t.Run(backend, func(t *testing.T) {
			s := newTestServer(t)
			if backend == "postgres" {
				pg := postgresTestDB(t)
				s.db = db.NewDB(pg)
				if err := s.db.AutoMigrate(
					&models.Actor{}, &models.Repo{}, &models.AccountDeletion{}, &models.InviteCode{}, &models.Token{}, &models.RefreshToken{},
					&models.Session{}, &models.SessionRefreshToken{}, &models.AppPassword{},
					&models.Block{}, &models.RecentBlocks{}, &models.RepeatedRecord{}, &models.Record{}, &models.PublicBlobRef{}, &models.PublicBlobIndex{},
					&models.Blob{}, &models.BlobPart{}, &models.Takedown{}, &models.ReservedKey{},
					&models.TwoFactorCredential{}, &models.TwoFactorBackupCode{},
					&provider.OauthToken{}, &provider.OauthUsedRefreshToken{}, &provider.OauthAuthorizationRequest{},
				); err != nil {
					t.Fatal(err)
				}
				if err := migrateSpaceTables(pg, slog.Default()); err != nil {
					t.Fatal(err)
				}
			}
			attachOauthProvider(t, s)
			s.echo = echo.New()
			s.echo.Validator = newTestValidator()
			s.addRoutes()
			s.evtman = s.newTestEvtman(t)
			s.repoman = NewRepoMan(s)
			acct := s.createTestAccount(t, "alice.pds.test")
			s.seedGenesisRepo(t, acct.Did, acct.SigningKey)
			fn(t, s, acct)
		})
	}
}
