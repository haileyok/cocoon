package provider

import (
	"database/sql/driver"
	"encoding/json"
	"fmt"
	"time"

	"gorm.io/gorm"
)

type ClientAuth struct {
	Method string
	Alg    string
	Kid    string
	Jkt    string
	Jti    string
	Exp    *float64
}

func (ca *ClientAuth) Scan(value any) error {
	b, ok := value.([]byte)
	if !ok {
		return fmt.Errorf("failed to unmarshal OauthParRequest value")
	}
	return json.Unmarshal(b, ca)
}

func (ca ClientAuth) Value() (driver.Value, error) {
	return json.Marshal(ca)
}

type ParRequest struct {
	AuthenticateClientRequestBase
	ResponseType        string  `form:"response_type" json:"response_type" query:"response_type" validate:"required"`
	CodeChallenge       *string `form:"code_challenge" json:"code_challenge" query:"code_challenge" validate:"required"`
	CodeChallengeMethod string  `form:"code_challenge_method" json:"code_challenge_method" query:"code_challenge_method" validate:"required"`
	State               string  `form:"state" json:"state" query:"state" validate:"required"`
	RedirectURI         string  `form:"redirect_uri" json:"redirect_uri" query:"redirect_uri" validate:"required"`
	Scope               string  `form:"scope" json:"scope" query:"scope" validate:"required"`
	LoginHint           *string `form:"login_hint" query:"login_hint" json:"login_hint,omitempty"`
	DpopJkt             *string `form:"dpop_jkt" query:"dpop_jkt" json:"dpop_jkt,omitempty"`
	ResponseMode        *string `form:"response_mode" json:"response_mode,omitempty" query:"response_mode"`
}

func (opr *ParRequest) Scan(value any) error {
	b, ok := value.([]byte)
	if !ok {
		return fmt.Errorf("failed to unmarshal OauthParRequest value")
	}
	return json.Unmarshal(b, opr)
}

func (opr ParRequest) Value() (driver.Value, error) {
	return json.Marshal(opr)
}

type OauthToken struct {
	gorm.Model
	ClientId       string     `gorm:"index"`
	ClientAuth     ClientAuth `gorm:"type:json"`
	Parameters     ParRequest `gorm:"type:json"`
	ExpiresAt      time.Time  `gorm:"index"`
	DeviceId       string
	Sub            string `gorm:"index"`
	SessionVersion int64  `gorm:"not null;default:0"`
	Code           string `gorm:"index"`
	Token          string `gorm:"uniqueIndex"`
	RefreshToken   string `gorm:"uniqueIndex"`
	Ip             string
	// RequestedScope is the scope the user consented to, before include:
	// expansion; Parameters.Scope holds the scope issued from it. A refresh
	// re-issues from RequestedScope, as the reference re-builds the token
	// scope from the request's parameters. Empty on sessions issued before
	// the column existed.
	RequestedScope string `gorm:"not null;default:''"`
}

// OauthUsedRefreshToken records a rotated refresh token, so a later replay
// can find and revoke its session. Only a SHA-256 digest is stored. Rows
// whose session no longer exists are pruned with expired OAuth tokens.
type OauthUsedRefreshToken struct {
	TokenHash    string `gorm:"primaryKey"`
	OauthTokenID uint   `gorm:"not null"`
}

type OauthAuthorizationRequest struct {
	gorm.Model
	ClientId       string     `gorm:"index"`
	ClientAuth     ClientAuth `gorm:"type:json"`
	Parameters     ParRequest `gorm:"type:json"`
	ExpiresAt      time.Time  `gorm:"index"`
	DeviceId       *string
	Sub            *string
	SessionVersion int64 `gorm:"not null;default:0"`
	// Code is looked up on every token exchange. The index covers only rows
	// with a code: anyone can add requests through PAR, and until consent
	// they have none. A query on code = ? implies code IS NOT NULL, so SQLite
	// and Postgres both use it. The reference PDS has the same partial index,
	// authorization_request_code_idx.
	Code     *string `gorm:"index:idx_oauth_authorization_requests_code,where:code IS NOT NULL"`
	Accepted *bool
	Ip       string
	// RequestId is how the authorize and sign-in pages find a request, and
	// it needs its own index. The primaryKey tag does not provide one: on
	// SQLite gorm makes id alone the primary key, and on Postgres the key is
	// (id, request_id), which leads with id. AutoMigrate can't change a
	// primary key, so the key stays. Request ids are 16 bytes from
	// crypto/rand, so the index can be unique.
	//
	// It is the last field because, on an existing table, AutoMigrate adds
	// missing indexes in field order and stops at the first that fails. A
	// unique index fails on a table that already holds a duplicate, and
	// declared last it can't keep the code or expires_at index from being
	// created. On a new table, gorm's CreateTable defers each CREATE INDEX,
	// so they run in reverse field order and this one comes first. That is
	// harmless: a new table is empty and can't hold a duplicate.
	RequestId string `gorm:"primaryKey;uniqueIndex:idx_oauth_authorization_requests_request_id"`
}
