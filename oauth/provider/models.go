package provider

import (
	"bytes"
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
	return StoredJSON(ca)
}

// StoredJSON is how a ClientAuth or a ParRequest is stored: json.Marshal without
// its escapes for HTML, which make six bytes of each "&", "<" and ">".
func StoredJSON(v any) ([]byte, error) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(b.Bytes(), []byte("\n")), nil
}

// ParRequest is the parameters of an authorization request, as stored with the
// request and then with the session. Fields added later are absent from rows
// written before them.
type ParRequest struct {
	AuthenticateClientRequestBase
	ResponseType        string  `json:"response_type"`
	CodeChallenge       *string `json:"code_challenge"`
	CodeChallengeMethod string  `json:"code_challenge_method"`
	// State is nil when the client sent none, and then goes unmentioned in
	// the redirect back.
	State        *string `json:"state,omitempty"`
	RedirectURI  string  `json:"redirect_uri"`
	Scope        string  `json:"scope"`
	LoginHint    *string `json:"login_hint,omitempty"`
	DpopJkt      *string `json:"dpop_jkt,omitempty"`
	ResponseMode *string `json:"response_mode,omitempty"`
	Prompt       *string `json:"prompt,omitempty"`
}

func (opr *ParRequest) Scan(value any) error {
	b, ok := value.([]byte)
	if !ok {
		return fmt.Errorf("failed to unmarshal OauthParRequest value")
	}
	return json.Unmarshal(b, opr)
}

func (opr ParRequest) Value() (driver.Value, error) {
	return StoredJSON(opr)
}

type OauthToken struct {
	// The columns of gorm.Model, but deleted_at without its index: no query looks for
	// deleted sessions, those of a client in all accounts, or those whose access token has
	// expired, and each refresh would write to the index on expires_at twice.
	ID             uint `gorm:"primaryKey"`
	CreatedAt      time.Time
	UpdatedAt      time.Time
	DeletedAt      gorm.DeletedAt
	ClientId       string
	ClientAuth     ClientAuth `gorm:"type:json"`
	Parameters     ParRequest `gorm:"type:json"`
	ExpiresAt      time.Time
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
	OauthTokenID uint   `gorm:"not null;index"`
}

type OauthAuthorizationRequest struct {
	// The columns of gorm.Model, but deleted_at without its index: PAR writes a row for
	// whoever asks, and no query looks for deleted ones. The same goes for client_id.
	ID         uint `gorm:"primaryKey"`
	CreatedAt  time.Time
	UpdatedAt  time.Time
	DeletedAt  gorm.DeletedAt
	ClientId   string
	ClientAuth ClientAuth `gorm:"type:json"`
	Parameters ParRequest `gorm:"type:json"`
	ExpiresAt  time.Time  `gorm:"index"`
	DeviceId   *string
	// Sub is the account, once it has consented. The index is for ending the
	// account's requests with its sessions, and has only the few that got there.
	Sub            *string `gorm:"index:idx_oauth_authorization_requests_sub,where:sub IS NOT NULL"`
	SessionVersion int64   `gorm:"not null;default:0"`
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
