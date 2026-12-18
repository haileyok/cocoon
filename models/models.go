package models

import (
	"context"
	"time"

	"github.com/Azure/go-autorest/autorest/to"
	"github.com/haileyok/cocoon/internal/backlinks"
	atcrypto "github.com/jcalabro/atmos/crypto"
	"gorm.io/gorm"
)

type TwoFactorType string

var (
	TwoFactorTypeNone  = TwoFactorType("none")
	TwoFactorTypeEmail = TwoFactorType("email")
)

type Repo struct {
	// (created_at, did) is listRepos's keyset; the index serves its pages.
	Did                            string    `gorm:"primaryKey;index:idx_repos_created_at_did,priority:2"`
	CreatedAt                      time.Time `gorm:"index:idx_repos_created_at_did,priority:1"`
	Email                          string    `gorm:"uniqueIndex"`
	EmailConfirmedAt               *time.Time
	EmailVerificationCode          *string
	EmailVerificationCodeExpiresAt *time.Time
	EmailUpdateCode                *string
	EmailUpdateCodeExpiresAt       *time.Time
	PasswordResetCode              *string `gorm:"index"`
	PasswordResetCodeExpiresAt     *time.Time
	PasswordResetCodeIssuedAt      *time.Time // a code is re-sent, not replaced, only for a while after this
	PlcOperationCode               *string
	PlcOperationCodeExpiresAt      *time.Time
	AccountDeleteCode              *string
	AccountDeleteCodeExpiresAt     *time.Time
	Password                       string
	SessionVersion                 int64 `gorm:"not null;default:0"`
	SigningKey                     []byte
	// KemKey is the account's #atproto_kem P-256 private key, with which it
	// establishes shared secrets for space repo MACs. Nil until created.
	KemKey []byte
	Rev    string
	Root   []byte
	// SinceFloor is the earliest rev that getRepo can tell newer blocks from.
	// See migrateSinceFloor.
	SinceFloor string
	// WrittenRev is the rev of the last commit that a version with this column
	// stored, or that a start of one has looked at. Where it isn't Rev, an older
	// version has written since. See olderWrites.
	WrittenRev *string
	// CheckedRev is the rev at which the whole tree was last known to be one that
	// atmos accepts, with repeated_records right about it. While it is Rev, a
	// write reads only the part of the tree that it changes. Whatever moves Root
	// in another way, or an older version, leaves it behind.
	CheckedRev  string `gorm:"not null;default:''"`
	Preferences []byte
	Deactivated bool
	// DeactivatedAt is when that was last set. It says nothing about an
	// account that isn't deactivated.
	DeactivatedAt *time.Time
	// InvitesDisabled is an operator's decision that the account should have
	// no invite codes of its own making.
	InvitesDisabled bool `gorm:"not null;default:false"`
	// TakedownRef marks an account taken down. Space data of a taken-down
	// account is neither served nor written.
	TakedownRef            *string
	TwoFactorCode          *string
	TwoFactorCodeExpiresAt *time.Time
	TwoFactorType          TwoFactorType `gorm:"default:none"`
	// Failed second-factor attempts since the last success, and the time
	// until which further attempts are refused once too many have failed.
	TwoFactorFailedAttempts int `gorm:"not null;default:0"`
	TwoFactorLockedUntil    *time.Time
	// Agent marks an account created as an automated agent's. It is set when
	// the account is created and nothing the account can do changes it.
	Agent bool `gorm:"not null;default:false"`
	// AgentPrincipal is the DID of the account that created the agent, when
	// it was created through createAgent; nil for agents created otherwise.
	AgentPrincipal *string
}

type TwoFactorCredentialType string

var (
	TwoFactorCredentialTOTP      = TwoFactorCredentialType("totp")
	TwoFactorCredentialYubicoOTP = TwoFactorCredentialType("yubico_otp")
)

// TwoFactorCredential is an authenticator app (TOTP) or a YubiKey slot
// programmed for Yubico OTP. When an account has any of these, they replace
// emailed sign-in codes entirely.
type TwoFactorCredential struct {
	ID        uint   `gorm:"primaryKey"`
	Did       string `gorm:"index;not null"`
	Type      TwoFactorCredentialType
	Name      string
	CreatedAt time.Time
	// TOTP shared secret, or the YubiKey slot's AES-128 key. Empty for a
	// YubiKey registered as it came from the factory, whose OTPs are checked
	// with Yubico's YubiCloud service instead (see UsesYubiCloud).
	Secret []byte
	// Yubico OTP only: the modhex public identity typed before each OTP, and
	// the 6-byte private identity found inside the encrypted block.
	PublicID  string `gorm:"index"`
	PrivateID []byte
	// Replay protection. TOTP stores the last accepted time step; Yubico OTP
	// stores the last accepted (session counter, session use) pair.
	LastStep    int64 `gorm:"not null;default:0"`
	LastCounter int   `gorm:"not null;default:0"`
	LastUse     int   `gorm:"not null;default:0"`
	LastUsedAt  *time.Time
}

// UsesYubiCloud reports whether this YubiKey's OTPs are checked by YubiCloud
// rather than decrypted locally with a stored AES key.
func (c *TwoFactorCredential) UsesYubiCloud() bool {
	return c.Type == TwoFactorCredentialYubicoOTP && len(c.Secret) == 0
}

// TwoFactorBackupCode is a single-use recovery code, stored as a SHA-256
// hash. Backup codes are only accepted when the account has at least one
// TwoFactorCredential.
type TwoFactorBackupCode struct {
	ID        uint   `gorm:"primaryKey"`
	Did       string `gorm:"index;not null"`
	CodeHash  []byte
	CreatedAt time.Time
	UsedAt    *time.Time
}

func (r *Repo) SignFor(ctx context.Context, did string, msg []byte) ([]byte, error) {
	k, err := atcrypto.ParsePrivateK256(r.SigningKey)
	if err != nil {
		return nil, err
	}

	sig, err := k.HashAndSign(msg)
	if err != nil {
		return nil, err
	}

	return sig, nil
}

// Status is the account status reported in sessions, getRepoStatus,
// listRepos and #account events. A takedown outranks deactivation, as in the
// reference PDS's formatAccountStatus.
func (r *Repo) Status() *string {
	switch {
	case r.TakedownRef != nil:
		return to.StringPtr("takendown")
	case r.Deactivated:
		return to.StringPtr("deactivated")
	}
	return nil
}

func (r *Repo) Active() bool {
	return r.Status() == nil
}

// TakenDown reports whether the account has been taken down by an
// administrator. A taken-down account's repo is hidden and its writes refused,
// like a deactivated account's, but (unlike deactivation) an admin can undo it.
func (r *Repo) TakenDown() bool {
	return r.TakedownRef != nil
}

type Actor struct {
	Did    string `gorm:"primaryKey"`
	Handle string `gorm:"uniqueIndex"`
}

type RepoActor struct {
	Repo
	Actor

	// HasAuthenticator says if there is a TwoFactorCredential for the account. It is nil
	// if that wasn't read with the account.
	HasAuthenticator *bool `gorm:"-"`
}

// PendingSignup is a new account's DID and keys, stored before the DID is
// published in the PLC directory and deleted with the account's creation. One
// that stays behind is a signup that stopped between the two: the next one for
// the handle continues it, and the DID is retired if none does.
type PendingSignup struct {
	Did        string    `gorm:"primaryKey"`
	CreatedAt  time.Time `gorm:"index"`
	Handle     string    `gorm:"index"`
	SigningKey []byte
	KemKey     []byte
	// Operation is the signed genesis operation, as JSON.
	Operation []byte
	// Retiring is set before the DID's tombstone is sent. Nothing continues
	// the signup after that.
	Retiring bool `gorm:"not null;default:false"`
}

// AccountDeletion is a deleted account that may still have rows in the tables
// that finishAccountDeletion clears. It goes with the last of them.
type AccountDeletion struct {
	Did       string    `gorm:"primaryKey"`
	CreatedAt time.Time `gorm:"index"`
	// EventsBefore is the first number that the event announcing the deletion can
	// have. Those of the account before it are not replayed any more, and go in the
	// background. It is nil if an older version deleted the account.
	EventsBefore *int64
	// EventsOnly is set once nothing else is left. Then the DID may have an
	// account again.
	EventsOnly bool `gorm:"not null;default:false"`
}

// Lexicon is the last good lexicon under a name that a token was issued with, see
// scopes.LexiconStore. Did is the account of the first such token.
type Lexicon struct {
	Nsid     string `gorm:"primaryKey"`
	Did      string `gorm:"not null;index"`
	UsedAt   int64  `gorm:"not null"` // up to a day old while it is in use
	Document []byte `gorm:"not null"`
}

// UnfinishedImport is an import that has begun to change the rows of an
// account's repo and has not come to its end. See server/import_store.go.
type UnfinishedImport struct {
	Did string `gorm:"primaryKey"`
	// Switched means that the imported repo is the account's. All that is left
	// to do is to remove what only the old one had. Until then the account has
	// the old one, and its rows can be a mix of both.
	Switched  bool
	CreatedAt time.Time
	// Owner is new for whoever begins to change the repo's rows, and who has another one
	// stops: see repoRows.mine. NULL if an older version wrote this.
	Owner string
}

// Takedown hides one public record or one blob of an account. It is about the
// record's path and not a version of it, and it outlives the record: neither
// writing it again nor importing the repo brings it back, only the operator.
type Takedown struct {
	Did string `gorm:"primaryKey"`
	// Subject is "<collection>/<rkey>", or a blob's CID.
	Subject   string `gorm:"primaryKey"`
	Ref       string
	CreatedAt time.Time
	// S3Key is where the blob's file is kept if it is on S3.
	S3Key string
}

// InviteCode is an invite code. Did is whose it is, or "admin".
type InviteCode struct {
	Code              string `gorm:"primaryKey"`
	Did               string `gorm:"index"`
	RemainingUseCount int
	Disabled          bool   `gorm:"not null;default:false"`
	CreatedBy         string `gorm:"not null;default:admin"`
	// CreatedAt is a datetime with milliseconds, so it sorts as text. The
	// default is for codes from before it was recorded.
	CreatedAt string `gorm:"not null;default:1970-01-01T00:00:00.000Z"`
}

// InviteCodeUse is an account created with an invite code. One that was deleted
// can come back with the same DID and the same code.
type InviteCodeUse struct {
	Code   string `gorm:"primaryKey"`
	UsedBy string `gorm:"primaryKey;index"`
	UsedAt string `gorm:"primaryKey"`
}

// Session is one password sign-in. It lasts as long as it keeps being
// refreshed, and every token issued for it names it: deleting the row ends all
// of them at once. Neither table holds a token, only the IDs inside them, which
// are worth nothing without the server's signature.
type Session struct {
	ID  string `gorm:"primaryKey"`
	Did string `gorm:"not null;index:idx_sessions_did_app_password,priority:1"`
	// SessionVersion is the account's when the session began. The session is
	// over once the account's has moved on.
	SessionVersion int64 `gorm:"not null;default:0"`
	// Scope is the access tokens' scope.
	Scope string `gorm:"not null"`
	// AppPassword is the name of the app password it began with, if it did.
	// Revoking that ends the session.
	AppPassword *string `gorm:"index:idx_sessions_did_app_password,priority:2"`
	// Legacy means the session's tokens are still the pair an earlier version
	// issued, whose rows are in tokens and refresh_tokens as well. Its first
	// refresh ends that. Each start looks for them, so they have an index.
	Legacy    bool      `gorm:"not null;default:false;index:idx_sessions_legacy,where:legacy"`
	CreatedAt time.Time `gorm:"not null"`
	// ExpiresAt is when the session can be deleted: when the last token issued for
	// it expires or up to a day later, see sessionExpiryMargin. Nothing else goes by it.
	ExpiresAt time.Time `gorm:"index;not null"`
}

// SessionRefreshToken is a refresh token that can still be used: a session's
// newest, or one exchanged a short while ago.
type SessionRefreshToken struct {
	ID        string `gorm:"primaryKey"` // the token's jti
	SessionID string `gorm:"not null;index:idx_session_refresh_tokens_did_session,priority:2"`
	Did       string `gorm:"not null;index:idx_session_refresh_tokens_did_session,priority:1"`
	// NextID is the token this one was exchanged for. Exchanging it again gives
	// that same token, so clients that refresh at once, or that lost the
	// answer, stay in one session.
	NextID    *string
	CreatedAt time.Time `gorm:"not null"`
	// ExpiresAt has an index for deleting the used ones. The unused one goes with its
	// session, so issuing it needn't write to that index.
	ExpiresAt time.Time `gorm:"not null;index:idx_session_refresh_tokens_used,where:next_id IS NOT NULL"`
}

// AppPassword is a password made for one app, which lets it do less than the
// account's own. It stays when that one changes.
type AppPassword struct {
	Did          string `gorm:"primaryKey"`
	Name         string `gorm:"primaryKey"`
	PasswordHash string `gorm:"not null"`
	// Tag is a few bits of a fast hash of the password, so that signing in
	// doesn't have to compare the slow hash of every one the account has.
	Tag        int       `gorm:"not null"`
	Privileged bool      `gorm:"not null;default:false"`
	CreatedAt  time.Time `gorm:"not null"`
}

// Scope is the scope of access tokens from signing in with it.
func (p *AppPassword) Scope() string {
	if p.Privileged {
		return "com.atproto.appPassPrivileged"
	}
	return "com.atproto.appPass"
}

// Token and RefreshToken are where versions before Session kept session tokens.
// Nothing signs in to them any more. They stay for one release so that a
// rollback finds its sessions: migrateSessions copies from them at startup, and
// whatever ends or refreshes a session removes its rows here too. A later
// release can drop both tables, Session.Legacy and migrateSessions.
type Token struct {
	Token          string `gorm:"primaryKey"`
	Did            string `gorm:"index"`
	SessionVersion int64  `gorm:"not null;default:0"`
	RefreshToken   string `gorm:"index"`
	CreatedAt      time.Time
	ExpiresAt      time.Time `gorm:"index:,sort:asc"`
}

// RefreshToken is the other half; see Token.
type RefreshToken struct {
	Token          string `gorm:"primaryKey"`
	Did            string `gorm:"index"`
	SessionVersion int64  `gorm:"not null;default:0"`
	CreatedAt      time.Time
	ExpiresAt      time.Time `gorm:"index:,sort:asc"`
}

type Record struct {
	Did       string `gorm:"primaryKey"`
	CreatedAt string
	Nsid      string `gorm:"primaryKey"`
	Rkey      string `gorm:"primaryKey"`
	Cid       string
	// Backlink is backlinks.Key, which BeforeCreate sets. Its indexes are
	// made by the server's migrateBacklinks. Rows that a version without it
	// wrote have NULL until then.
	Backlink *int64
	Value    []byte
}

// BeforeCreate runs for every insert and upsert, so no writer can leave a
// record out of the backlink index.
func (r *Record) BeforeCreate(*gorm.DB) error {
	r.Backlink = backlinks.Key(r.Did, r.Nsid, r.Value)
	return nil
}

// PublicBlobRef is one public record's reference, independent of whether the
// blob payload exists. Rev is the last commit that wrote the referring record;
// an empty revision means unknown history and must never be filtered out.
type PublicBlobRef struct {
	Did     string `gorm:"primaryKey;index:idx_public_blob_did_cid_rev,priority:1"`
	Nsid    string `gorm:"primaryKey"`
	Rkey    string `gorm:"primaryKey"`
	BlobCid string `gorm:"primaryKey;index:idx_public_blob_did_cid_rev,priority:2"`
	Rev     string `gorm:"not null;default:'';index:idx_public_blob_did_cid_rev,priority:3"`
}

// PublicBlobIndex tracks the durable keyset cursor of the legacy backfill.
// Only Complete authorizes treating a missing reference as absent. Rev is the
// repository revision the index was last brought up to date with.
type PublicBlobIndex struct {
	Did      string `gorm:"primaryKey"`
	Nsid     string
	Rkey     string
	Complete bool
	Rev      string
}

type Block struct {
	Did   string `gorm:"primaryKey;index:idx_blocks_by_rev"`
	Cid   []byte `gorm:"primaryKey"`
	Rev   string `gorm:"index:idx_blocks_by_rev,sort:desc"`
	Value []byte
}

// DatabaseNeed is something about the database that a version has to know, or it would
// answer wrongly. One that finds a name here that it doesn't know doesn't open the database:
// see db.CheckNeeds. This version writes none and doesn't make the table. No table and an
// empty one mean the same.
//
// A later version that wants to store something in a way that this one would overlook, as
// opposed to fail at, makes the table and writes a name before, or in the transaction with,
// the first such thing. Its command that undoes it deletes the name in the transaction with
// the last. Hint says how to go back, for a person to read: this version prints it and
// nothing more.
//
// A server looks here only when it starts. One that is already running goes on without
// knowing what another process has written since, until its next start, and nothing keeps
// two processes apart. So only the server itself may write a name, or a command for which
// the server has to be stopped.
type DatabaseNeed struct {
	Name string `gorm:"primaryKey"`
	Hint string
}

// RecentBlocks holds the blocks that an account's last commits wrote and that are still
// in its repo, together in one value: see internal/recentblocks. Root is the repo's head
// when that was written. A row with another head than the repo's counts as none: a version
// that doesn't know these rows has replaced the repo.
//
// A block can be here and in blocks. The version that writes these rows doesn't look
// whether blocks has a new one already, as that would be a read at another place on the
// disk. So each place has its own link to it, and repeated_records doesn't count the one of
// the row, until its blocks move to blocks. A tree node can also be there because an older
// version left it behind. A record that only the row has is counted with all its links.
//
// What a later version wants to keep here has two places. If it is only a copy, to save
// reads, it goes in a column of its own: this version reads no others than these, and
// deletes a row as a whole. An older version that writes to a repo doesn't update such a
// column, so whoever reads it compares Root first. What is nowhere else goes in Data, whose
// first byte is then another one (recentblocks.Version), or whose blocks have a new kind.
// This version refuses to read such a row and leaves it as it is, so the account can't be
// used until the later version runs again.
//
// This version writes none. It reads those that a later one has left, and moves them to
// blocks: see server/recent_blocks.go.
type RecentBlocks struct {
	Did  string `gorm:"primaryKey"`
	Root []byte `gorm:"not null"`
	Data []byte `gorm:"not null"`
}

// RepeatedRecord is a block that an account's repo links more than once: a record
// that several keys hold, or one whose bytes are also a tree node's. Links is the
// number of keys, plus one if it is a node or the commit too. A block without a
// row has one link at most. Deleting a link deletes the block only if no other is
// left. The rows mean something only while the repo's CheckedRev is its Rev. See
// server/repo_change.go.
type RepeatedRecord struct {
	Did   string `gorm:"primaryKey"`
	Cid   []byte `gorm:"primaryKey"`
	Links int64  `gorm:"not null"`
}

type Blob struct {
	ID        uint
	CreatedAt string `gorm:"index"`
	Did       string `gorm:"index;index:idx_blob_did_cid"`
	Cid       []byte `gorm:"index;index:idx_blob_did_cid"`
	RefCount  int
	Storage   string `gorm:"default:sqlite"`
	// MimeType and Size are what uploadBlob measured. Rows uploaded before
	// they were recorded hold NULL.
	MimeType *string
	Size     *int64
	// Untethered marks an upload no record has referenced yet, the reference
	// PDS's temporary blob. The first record write naming it must declare
	// the recorded MimeType and Size.
	Untethered bool `gorm:"default:false"`
}

type BlobPart struct {
	Blob   Blob
	BlobID uint `gorm:"primaryKey"`
	Idx    int  `gorm:"primaryKey"`
	Data   []byte
}

type ReservedKey struct {
	KeyDid     string  `gorm:"primaryKey"`
	Did        *string `gorm:"index"`
	PrivateKey []byte
	CreatedAt  time.Time `gorm:"index"`
}

// EventLogStart is the seq of the first event that this database could hold,
// in one row. If the oldest event stored has it, none was pruned. A database
// from before this was recorded has no row.
type EventLogStart struct {
	ID  int64 `gorm:"primaryKey;autoIncrement:false"`
	Seq int64
}

type EventRecord struct {
	Seq int64 `gorm:"primaryKey;autoIncrement:false"`
	// CreatedAt is indexed for the retention sweep, which selects by it.
	CreatedAt time.Time `gorm:"index"`
	// Did has no index: every write would pay for it, and only the deletion of an
	// account looks for its events. See removeDeletedEvents.
	Did  string
	Type string
	Data []byte
}
