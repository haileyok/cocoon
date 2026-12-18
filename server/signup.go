package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/haileyok/cocoon/internal/carutil"
	"github.com/haileyok/cocoon/internal/db"
	"github.com/haileyok/cocoon/internal/firehose"
	"github.com/haileyok/cocoon/internal/httpclient"
	"github.com/haileyok/cocoon/internal/repocore"
	"github.com/haileyok/cocoon/models"
	"github.com/haileyok/cocoon/plc"
	"github.com/haileyok/cocoon/recording_blockstore"
	"github.com/haileyok/cocoon/sqlite_blockstore"
	"github.com/jcalabro/atmos"
	comatproto "github.com/jcalabro/atmos/api/comatproto"
	"github.com/jcalabro/atmos/cbor"
	atcrypto "github.com/jcalabro/atmos/crypto"
	"github.com/jcalabro/atmos/mst"
	"github.com/jcalabro/gt"
	"gorm.io/gorm"
)

// A new account is in two places that can't commit together: its DID in the
// PLC directory, for good, and everything else in the database. So signUp goes
// in three steps, after the caller has checked all that can be refused:
//
//  1. store the DID, its keys and the genesis operation as a PendingSignup;
//  2. send the operation to the PLC directory;
//  3. store the account, its repo, its session, its events and the use of its
//     invite, and delete the PendingSignup, in one transaction.
//
// Once it starts, the client going away doesn't stop it. What is left when it
// stops all the same, be it by a crash or an error:
//
//	before 1 is stored   nothing
//	between 1 and 2      a PendingSignup, whose DID PLC doesn't know
//	during 2             a PendingSignup, whose DID PLC may know
//	between 2 and 3      a PendingSignup, whose DID PLC knows
//	after 3 is stored    the account, announced. The client may not have heard
//	                     of it: trying again says the handle is taken, and
//	                     signing in works. Only the mail may not be sent.
//
// No invite is used before 3, so there is none to give back. A signup for the
// same handle looks for a PendingSignup, asks PLC whether its DID exists, and
// continues from there with the same DID and keys. That is safe whoever asks:
// the DID was never given to anyone, and says nothing but what the new request
// would have it say (see resumeSignup). After pendingSignupTTL without one,
// accountCleanupRoutine retires the DID in PLC, and only then drops its keys.
// Which of the two happens is decided in the row, since `cocoon create-agent`
// continues signups from another process than the server's.

const (
	// signupTimeout bounds steps 1 to 3, with plcSendTimeout for the second.
	// An operation not answered by then may still be accepted.
	signupTimeout    = 90 * time.Second
	plcSendTimeout   = 45 * time.Second
	plcLookupTimeout = 15 * time.Second

	// pendingSignupTTL is how long a signup that stopped halfway can be
	// continued. It is far longer than signupTimeout, so nothing is retired
	// while its operation is still on its way.
	pendingSignupTTL       = time.Hour
	accountCleanupInterval = 10 * time.Minute
	// settledElsewhereInterval is how often a server that lost an import to another one
	// looks whether that is done. Without such an import it looks at nothing.
	settledElsewhereInterval = 5 * time.Second
)

// The reasons storing an account is refused, once its DID may exist.
var (
	errSignupHandleTaken = errors.New("handle already taken")
	errSignupEmailTaken  = errors.New("email already taken")
	errSignupDidTaken    = errors.New("an account with this did already exists")
	errSignupInviteSpent = errors.New("invite code has no uses left")
)

// signup describes a new account. The caller has validated it all, and holds
// the handle's lock (handleLocks).
type signup struct {
	handle, email string
	passwordHash  string
	// inviteCode is the code to use up, or "".
	inviteCode string
	// verificationCode is the code mailed to confirm the email, or "".
	verificationCode string

	// For a new DID.
	recoveryKey string
	alsoKnownAs []string

	// For a DID the account brings: the DID, the keys to use, and the
	// reservations they came from, if any, to delete with the creation. The
	// account starts deactivated and is not announced.
	did         string
	signingKey  *atcrypto.K256PrivateKey
	kemKey      *atcrypto.P256PrivateKey
	reservedKey *models.ReservedKey
	reservedKem *models.ReservedKemKey

	// agent marks an automated agent's account. It signs in with OAuth, so it
	// gets no session.
	agent          bool
	agentPrincipal string
}

// signUp creates an account and, unless it is an agent's, its first session.
func (s *Server) signUp(ctx context.Context, in *signup) (*models.Repo, *Session, error) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), signupTimeout)
	defer cancel()

	repo := &models.Repo{
		Did:            in.did,
		CreatedAt:      time.Now(),
		Email:          in.email,
		Password:       in.passwordHash,
		SessionVersion: initialSessionVersion(),
		Agent:          in.agent,
	}
	if in.verificationCode != "" {
		expires := time.Now().Add(emailCodeLifetime).UTC()
		repo.EmailVerificationCode, repo.EmailVerificationCodeExpiresAt = &in.verificationCode, &expires
	}
	if in.agentPrincipal != "" {
		repo.AgentPrincipal = &in.agentPrincipal
	}
	if in.did != "" {
		repo.Deactivated = true
		repo.DeactivatedAt = &repo.CreatedAt
		repo.SigningKey, repo.KemKey = in.signingKey.Bytes(), in.kemKey.Bytes()
	} else {
		pending, err := s.publishNewDid(ctx, in)
		if err != nil {
			return nil, nil, err
		}
		repo.Did, repo.SigningKey, repo.KemKey = pending.Did, pending.SigningKey, pending.KemKey
	}

	sess, err := s.storeNewAccount(ctx, in, repo)
	if err != nil {
		return nil, nil, err
	}
	return repo, sess, nil
}

// publishNewDid returns a DID that is in the PLC directory, belongs to nobody,
// and says what in asks for.
func (s *Server) publishNewDid(ctx context.Context, in *signup) (*models.PendingSignup, error) {
	pending, state, err := s.resumeSignup(ctx, in)
	if err != nil {
		return nil, err
	}
	if pending == nil {
		if pending, err = s.newPendingSignup(in); err != nil {
			return nil, err
		}
		if err := s.db.Create(ctx, pending, nil).Error; err != nil {
			return nil, fmt.Errorf("storing the keys of %s: %w", pending.Did, err)
		}
	}
	if state == genesisCurrent {
		return pending, nil
	}

	var op plc.Operation
	if err := json.Unmarshal(pending.Operation, &op); err != nil {
		return nil, err
	}
	sendCtx, cancel := context.WithTimeout(ctx, plcSendTimeout)
	defer cancel()
	sendErr := s.plcClient.SendOperation(sendCtx, pending.Did, &op)
	if sendErr == nil {
		return pending, nil
	}
	// It may be the answer that was lost, not the operation. If asking tells
	// nothing, the next attempt asks again.
	if state, err := s.genesisState(ctx, pending); err == nil && state == genesisCurrent {
		s.logger.Warn("the PLC directory accepted an operation it reported as failed", "did", pending.Did, "error", sendErr)
		return pending, nil
	}
	return nil, fmt.Errorf("publishing %s: %w", pending.Did, sendErr)
}

// newPendingSignup makes up the keys and the DID of a new account.
func (s *Server) newPendingSignup(in *signup) (*models.PendingSignup, error) {
	signingKey, err := atcrypto.GenerateK256()
	if err != nil {
		return nil, err
	}
	kemKey, kemDidKey, err := newKemKey()
	if err != nil {
		return nil, err
	}
	did, op, err := s.plcClient.CreateDID(signingKey, kemDidKey, in.recoveryKey, in.handle, in.alsoKnownAs...)
	if err != nil {
		return nil, err
	}
	opJSON, err := json.Marshal(op)
	if err != nil {
		return nil, err
	}
	return &models.PendingSignup{
		Did: did, CreatedAt: time.Now(), Handle: in.handle,
		SigningKey: signingKey.Bytes(), KemKey: kemKey.Bytes(), Operation: opJSON,
	}, nil
}

// resumeSignup finds a signup for in's handle that stopped before the account
// was stored, and can be continued for in: its genesis operation is the one in
// would get with the same keys, so it names the same recovery key and aliases,
// and nobody has changed the DID since. It returns nil if there is none.
func (s *Server) resumeSignup(ctx context.Context, in *signup) (*models.PendingSignup, genesisState, error) {
	var rows []models.PendingSignup
	if err := s.db.Client().WithContext(ctx).Where("handle = ? AND NOT retiring", in.handle).Order("created_at, did").Find(&rows).Error; err != nil {
		return nil, 0, err
	}
	for i := range rows {
		same, err := s.sameGenesis(&rows[i], in)
		if err != nil {
			return nil, 0, fmt.Errorf("reading the pending signup of %s: %w", rows[i].Did, err)
		}
		if !same {
			continue
		}
		// From here on it is as good as new, unless it is already being
		// retired.
		renewed := s.db.Exec(ctx, "UPDATE pending_signups SET created_at = ? WHERE did = ? AND NOT retiring", nil, time.Now(), rows[i].Did)
		if renewed.Error != nil {
			return nil, 0, fmt.Errorf("continuing the pending signup of %s: %w", rows[i].Did, renewed.Error)
		}
		if renewed.RowsAffected == 0 {
			continue
		}
		state, err := s.genesisState(ctx, &rows[i])
		if err != nil {
			return nil, 0, fmt.Errorf("looking up %s: %w", rows[i].Did, err)
		}
		if state != genesisSuperseded {
			return &rows[i], state, nil
		}
	}
	return nil, 0, nil
}

// sameGenesis reports whether in, given row's keys, would publish what row's
// operation does.
func (s *Server) sameGenesis(row *models.PendingSignup, in *signup) (bool, error) {
	signingKey, err := atcrypto.ParsePrivateK256(row.SigningKey)
	if err != nil {
		return false, err
	}
	kemKey, err := atcrypto.ParsePrivateP256(row.KemKey)
	if err != nil {
		return false, err
	}
	var have plc.Operation
	if err := json.Unmarshal(row.Operation, &have); err != nil {
		return false, err
	}
	_, want, err := s.plcClient.CreateDID(signingKey, kemKey.PublicKey().DIDKey(), in.recoveryKey, in.handle, in.alsoKnownAs...)
	if err != nil {
		return false, err
	}
	// The signatures may differ over the same operation.
	have.Sig, want.Sig = "", ""
	a, err := have.MarshalCBOR()
	if err != nil {
		return false, err
	}
	b, err := want.MarshalCBOR()
	if err != nil {
		return false, err
	}
	return bytes.Equal(a, b), nil
}

// genesisState is what the PLC directory holds for a DID made here.
type genesisState int

const (
	genesisUnpublished genesisState = iota // nothing
	genesisCurrent                         // the genesis operation, and nothing since
	genesisSuperseded                      // a later operation: a tombstone, or one by the recovery key's holder
)

// genesisState asks the PLC directory about a pending signup's DID. A DID is
// the hash of its genesis operation, so if it exists at all, the operation
// stored here created it.
func (s *Server) genesisState(ctx context.Context, row *models.PendingSignup) (genesisState, error) {
	var op plc.Operation
	if err := json.Unmarshal(row.Operation, &op); err != nil {
		return 0, err
	}
	genesis, err := op.CID()
	if err != nil {
		return 0, err
	}
	ctx, cancel := context.WithTimeout(ctx, plcLookupTimeout)
	defer cancel()
	_, last, err := s.plcClient.GetLastOp(ctx, row.Did)
	var status *plc.StatusError
	switch {
	case errors.As(err, &status) && status.StatusCode == http.StatusNotFound:
		return genesisUnpublished, nil
	case err != nil:
		return 0, err
	case last == genesis:
		return genesisCurrent, nil
	}
	return genesisSuperseded, nil
}

// storeNewAccount stores repo, whose DID and keys are set, as a whole account,
// or nothing. It sets repo's head.
func (s *Server) storeNewAccount(ctx context.Context, in *signup, repo *models.Repo) (*Session, error) {
	genesis, err := newGenesisRepo(repo.Did, repo.SigningKey)
	if err != nil {
		return nil, err
	}
	repo.Root, repo.Rev, repo.WrittenRev = genesis.root.Bytes(), genesis.rev, &genesis.rev
	events, err := newAccountEvents(repo, in.handle, genesis)
	if err != nil {
		return nil, err
	}

	var sess *Session
	write := func(tx *db.DB) ([]*firehose.Event, error) {
		// The primary keys and unique indexes refuse a DID, handle or email
		// taken since the caller looked.
		if err := tx.Create(ctx, repo, nil).Error; err != nil {
			return nil, fmt.Errorf("inserting repo: %w", err)
		}
		if err := tx.Create(ctx, &models.Actor{Did: repo.Did, Handle: in.handle}, nil).Error; err != nil {
			return nil, fmt.Errorf("inserting actor: %w", err)
		}
		if in.inviteCode != "" {
			used, err := consumeInviteCode(ctx, tx, in.inviteCode, repo.Did)
			if err != nil {
				return nil, fmt.Errorf("using the invite code: %w", err)
			}
			if !used {
				return nil, errSignupInviteSpent
			}
		}
		if err := sqlite_blockstore.New(ctx, repo.Did, tx).AtRev(genesis.rev).PutMany(genesis.blocks); err != nil {
			return nil, fmt.Errorf("inserting the genesis repo: %w", err)
		}
		if in.did != "" {
			// A brought DID's document doesn't name the KEM key yet.
			if err := registerSpacesMigration(ctx, tx, repo.Did, repo.Deactivated); err != nil {
				return nil, fmt.Errorf("registering spaces migration: %w", err)
			}
			// See pruneLostAppPasswords: those of an account it had here before.
			if err := tx.Exec(ctx, "DELETE FROM app_passwords WHERE did = ?", nil, repo.Did).Error; err != nil {
				return nil, fmt.Errorf("deleting the app passwords of an earlier account: %w", err)
			}
		}
		// A reservation may already be the DID's published key. Only the one
		// used goes, and only as the account's own copy is stored.
		if in.reservedKey != nil {
			if err := tx.Exec(ctx, "DELETE FROM reserved_keys WHERE key_did = ?", nil, in.reservedKey.KeyDid).Error; err != nil {
				return nil, fmt.Errorf("deleting the used key reservation: %w", err)
			}
		}
		if in.reservedKem != nil {
			if err := deleteReservedKemKey(ctx, tx, in.reservedKem); err != nil {
				return nil, fmt.Errorf("deleting the used kem key reservation: %w", err)
			}
		}
		if err := tx.Exec(ctx, "DELETE FROM pending_signups WHERE did = ?", nil, repo.Did).Error; err != nil {
			return nil, fmt.Errorf("deleting the pending signup: %w", err)
		}
		if in.agent {
			return events, nil
		}
		var err error
		if sess, err = s.createSessionWithDB(ctx, tx, repo); err != nil {
			return nil, fmt.Errorf("creating the session: %w", err)
		}
		return events, nil
	}
	if len(events) > 0 {
		err = s.evtpersister.persistEvents(ctx, write)
	} else {
		err = s.db.Transaction(ctx, func(tx *db.DB) error {
			_, err := write(tx)
			return err
		})
	}
	if err == nil {
		if sess != nil {
			s.rememberTokens(sess)
		}
		return sess, nil
	}
	return s.settleNewAccount(ctx, in, repo, sess, err)
}

// settleNewAccount finds out what became of a transaction that reported err.
// A COMMIT whose answer was lost may have stored the account, and a constraint
// says only that something was taken.
func (s *Server) settleNewAccount(ctx context.Context, in *signup, repo *models.Repo, sess *Session, err error) (*Session, error) {
	if errors.Is(err, errSignupInviteSpent) {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()

	existing, lookupErr := s.getRepoActorByDid(ctx, repo.Did)
	switch {
	case lookupErr == nil && existing.Password == repo.Password:
		// This signup's own: no two hashes are alike.
		s.logger.Warn("a new account was stored although its transaction reported an error", "did", repo.Did, "error", err)
		return sess, nil
	case lookupErr == nil && in.did == "":
		// An earlier attempt at this signup, whose COMMIT took effect late.
		return nil, errSignupHandleTaken
	case lookupErr == nil:
		return nil, errSignupDidTaken
	case !errors.Is(lookupErr, gorm.ErrRecordNotFound):
		return nil, errors.Join(err, lookupErr)
	}
	if _, lookupErr := s.getActorByHandle(ctx, in.handle); lookupErr == nil {
		return nil, errSignupHandleTaken
	}
	if _, lookupErr := s.getRepoByEmail(ctx, in.email); lookupErr == nil {
		return nil, errSignupEmailTaken
	}
	return nil, err
}

// genesisRepo is a new account's repo: a signed commit of an empty tree.
type genesisRepo struct {
	root   cbor.CID
	rev    string
	blocks []carutil.Block
	car    []byte // blocks, as the #commit event carries them
}

func newGenesisRepo(did string, signingKey []byte) (*genesisRepo, error) {
	bs := recording_blockstore.New(mst.NewMemBlockStore())
	r := &openedRepo{did: did, tree: mst.NewTree(bs), clock: atmos.NewTIDClock(0)}
	root, rev, err := commitRepo(bs, r, signingKey)
	if err != nil {
		return nil, fmt.Errorf("committing the genesis repo: %w", err)
	}
	car, err := repocore.CommitCAR(bs, root, r.data, nil, nil)
	if err != nil {
		return nil, fmt.Errorf("writing the genesis commit's CAR: %w", err)
	}
	return &genesisRepo{root: root, rev: rev, blocks: bs.GetWriteLog(), car: car}, nil
}

// newAccountEvents announces a new account, with the events and the order of
// the reference's sequenceAccountCreation. One that brought its DID is
// announced when it is activated.
func newAccountEvents(repo *models.Repo, handle string, genesis *genesisRepo) ([]*firehose.Event, error) {
	if !repo.Active() {
		return nil, nil
	}
	var commit []byte
	for _, b := range genesis.blocks {
		if b.CID == genesis.root {
			commit = b.Data
		}
	}
	head, err := syncCar(genesis.root, commit)
	if err != nil {
		return nil, err
	}
	now := httpclient.FormatISO8601(time.Now())
	return []*firehose.Event{
		{RepoIdentity: &comatproto.SyncSubscribeRepos_Identity{DID: repo.Did, Handle: gt.Some(handle), Time: now}},
		// Relays learn the account's hosting status without waiting for a
		// later change of it.
		{RepoAccount: &comatproto.SyncSubscribeRepos_Account{DID: repo.Did, Active: true, Time: now}},
		// The first commit follows none: since is null and prevData absent.
		{RepoCommit: &comatproto.SyncSubscribeRepos_Commit{
			Repo: repo.Did, Commit: lexLink(genesis.root), Rev: genesis.rev, Blocks: genesis.car, Time: now,
		}},
		{RepoSync: &comatproto.SyncSubscribeRepos_Sync{DID: repo.Did, Rev: genesis.rev, Blocks: head, Time: now}},
	}, nil
}

// accountCleanupRoutine ends what stopped halfway: it retires the DIDs of
// signups that nobody continued, and removes what imports left. What deleted accounts
// left can take so long that accountDeletionRoutine does it.
func (s *Server) accountCleanupRoutine(ctx context.Context) {
	ticker := time.NewTicker(accountCleanupInterval)
	defer ticker.Stop()
	settled := time.NewTicker(settledElsewhereInterval)
	defer settled.Stop()
	for {
		if err := s.settleImports(ctx); err != nil && ctx.Err() == nil {
			s.logger.Error("finishing interrupted imports", "error", err)
		}
		if err := s.removeDeletedEvents(ctx); err != nil && ctx.Err() == nil {
			s.logger.Error("removing the past events of deleted accounts; will try again", "error", err)
		}
		s.sayWhenDone(ctx)
		if err := s.retirePendingSignups(ctx, time.Now()); err != nil && ctx.Err() == nil {
			s.logger.Error("retiring the DIDs of unfinished signups", "error", err)
		}
		for next := false; !next; {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				next = true
			case <-settled.C:
				s.openSettled(ctx)
			}
		}
	}
}

// retirePendingSignups retires the pending signups older than
// pendingSignupTTL. It leaves one it can't retire, usually because the PLC
// directory is away, to the next run.
func (s *Server) retirePendingSignups(ctx context.Context, now time.Time) error {
	cutoff := now.Add(-pendingSignupTTL)
	var rows []models.PendingSignup
	if err := s.db.Client().WithContext(ctx).Where("created_at < ?", cutoff).Order("created_at, did").Find(&rows).Error; err != nil {
		return err
	}
	var errs []error
	for i := range rows {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		unlock, ok := s.handleLocks.tryLock(rows[i].Handle)
		if !ok {
			continue // a signup may be continuing it
		}
		if err := s.retirePendingSignup(ctx, &rows[i], cutoff); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", rows[i].Did, err))
		}
		unlock()
	}
	return errors.Join(errs...)
}

func (s *Server) retirePendingSignup(ctx context.Context, row *models.PendingSignup, cutoff time.Time) error {
	// It may have been continued since it was listed. One that was claimed and
	// not finished stays claimed: its tombstone may still be on its way.
	claimed := s.db.Exec(ctx, "UPDATE pending_signups SET retiring = ? WHERE did = ? AND created_at < ?", nil, true, row.Did, cutoff)
	if claimed.Error != nil || claimed.RowsAffected == 0 {
		return claimed.Error
	}
	// An account and its pending signup are never both stored. Should they
	// be, retiring the DID would destroy the account.
	if exists, err := s.accountExists(ctx, row.Did); err != nil {
		return err
	} else if exists {
		return errors.New("there is an account with this DID, so it is not retired")
	}

	state, err := s.genesisState(ctx, row)
	if err != nil {
		return err
	}
	outcome := "never published"
	switch state {
	case genesisCurrent:
		var op plc.Operation
		if err := json.Unmarshal(row.Operation, &op); err != nil {
			return err
		}
		genesis, err := op.CID()
		if err != nil {
			return err
		}
		sendCtx, cancel := context.WithTimeout(ctx, plcSendTimeout)
		defer cancel()
		if err := s.plcClient.Tombstone(sendCtx, row.Did, genesis); err != nil {
			return fmt.Errorf("sending its tombstone: %w", err)
		}
		outcome = "retired"
	case genesisSuperseded:
		// A tombstone whose answer was lost, or the recovery key's holder
		// has taken the DID over, whose keys outrank those held here.
		outcome = "already changed in the PLC directory"
	}
	if err := s.db.Exec(ctx, "DELETE FROM pending_signups WHERE did = ?", nil, row.Did).Error; err != nil {
		return err
	}
	s.logger.Info("dropped an unfinished signup", "did", row.Did, "handle", row.Handle, "outcome", outcome)
	return nil
}
