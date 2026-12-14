package server

import (
	"context"
	"time"

	"github.com/golang-jwt/jwt/v4"
	"github.com/google/uuid"
	"github.com/haileyok/cocoon/internal/db"
	"github.com/haileyok/cocoon/models"
)

type Session struct {
	AccessToken  string
	RefreshToken string
}

func (s *Server) createSession(ctx context.Context, repo *models.Repo) (*Session, error) {
	return s.createSessionWithDB(ctx, s.db, repo)
}

// createSessionWithDB lets refresh rotation persist both tokens in its transaction.
func (s *Server) createSessionWithDB(ctx context.Context, database *db.DB, repo *models.Repo) (*Session, error) {
	return s.createSessionWithScope(ctx, database, repo, "com.atproto.access")
}

// takendownScope marks a taken-down account's restricted access token, as the
// reference PDS's com.atproto.takendown auth scope does.
const takendownScope = "com.atproto.takendown"

func (s *Server) createSessionWithScope(ctx context.Context, database *db.DB, repo *models.Repo, accessScope string) (*Session, error) {
	now := time.Now()
	accexp := now.Add(3 * time.Hour)
	refexp := now.Add(7 * 24 * time.Hour)
	jti := uuid.NewString()

	accessClaims := jwt.MapClaims{
		"scope": accessScope,
		"aud":   s.config.Did,
		"sub":   repo.Did,
		"iat":   now.UTC().Unix(),
		"exp":   accexp.UTC().Unix(),
		"jti":   jti,
	}

	accessToken := jwt.NewWithClaims(jwt.SigningMethodES256, accessClaims)
	accessToken.Header["kid"] = s.publicKid
	accessString, err := accessToken.SignedString(s.privateKey)
	if err != nil {
		return nil, err
	}

	refreshClaims := jwt.MapClaims{
		"scope": "com.atproto.refresh",
		"aud":   s.config.Did,
		"sub":   repo.Did,
		"iat":   now.UTC().Unix(),
		"exp":   refexp.UTC().Unix(),
		"jti":   jti,
	}

	refreshToken := jwt.NewWithClaims(jwt.SigningMethodES256, refreshClaims)
	refreshString, err := refreshToken.SignedString(s.privateKey)
	if err != nil {
		return nil, err
	}

	if err := database.Create(ctx, &models.Token{
		Token:          accessString,
		Did:            repo.Did,
		SessionVersion: repo.SessionVersion,
		RefreshToken:   refreshString,
		CreatedAt:      now,
		ExpiresAt:      accexp,
	}, nil).Error; err != nil {
		return nil, err
	}

	if err := database.Create(ctx, &models.RefreshToken{
		Token:          refreshString,
		Did:            repo.Did,
		SessionVersion: repo.SessionVersion,
		CreatedAt:      now,
		ExpiresAt:      refexp,
	}, nil).Error; err != nil {
		return nil, err
	}

	return &Session{
		AccessToken:  accessString,
		RefreshToken: refreshString,
	}, nil
}
