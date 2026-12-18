package server

import (
	"context"
	"errors"
	"math/rand/v2"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/haileyok/cocoon/identity"
	"github.com/haileyok/cocoon/internal/db"
	"github.com/haileyok/cocoon/internal/firehose"
	"github.com/haileyok/cocoon/internal/httpclient"
	"github.com/haileyok/cocoon/models"
	"github.com/haileyok/cocoon/oauth/scopes"
	"github.com/haileyok/cocoon/plc"
	comatproto "github.com/jcalabro/atmos/api/comatproto"
	atcrypto "github.com/jcalabro/atmos/crypto"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// Accounts created before #atproto_kem keys existed have none in their DID
// document, so syncers can't establish a shared secret for their space repos.
// The spaces migration publishes a key for each, following the reference's
// spaces-migration at bluesky-social/atproto @atproto/pds@0.6.0: one account
// at a time at a gentle pace, starting at a random time within a window so
// that hosts don't all load PLC at once. When PLC pushes back, the whole
// publisher backs off. An account that brought its DID gets a row too, and is
// published once it is activated. Like the space notification worker, this
// assumes one Cocoon process per database.

// SpacesMigrationConfig configures the spaces migration.
type SpacesMigrationConfig struct {
	// State is enabled (publish), disabled (don't), or complete (every
	// account's key is published, so a DID document must name it).
	State string
	// PublishInterval is the pause between two accounts (default 4.5s).
	PublishInterval time.Duration
	// JitterWindow is the window the first publish starts within at random
	// (default 24h).
	JitterWindow time.Duration
}

const (
	spacesMigrationEnabled  = "enabled"
	spacesMigrationComplete = "complete"

	spacesMigrationPollInterval = time.Minute
	spacesMigrationPlcTimeout   = 30 * time.Second
	spacesMigrationRetryBase    = time.Minute
	spacesMigrationRetryCap     = 24 * time.Hour
	spacesMigrationBackoffBase  = 30 * time.Second
	spacesMigrationBackoffCap   = time.Hour
)

// Why this host can't publish an account's key. The account must then
// publish it itself, from getRecommendedDidCredentials.
const (
	unpublishableTombstoned  = "tombstoned"
	unpublishableRotationKey = "rotation-key-not-held"
	unpublishableSigningKey  = "signing-key-not-held"
	unpublishableDidWeb      = "did-web"
)

const spacesMigrationStateRowID = 1

// spacesMigrationPublisher is the publisher's state, for _health.
type spacesMigrationPublisher struct {
	mu    sync.Mutex
	state string
	wake  chan struct{}
}

func newSpacesMigrationPublisher(cfg SpacesMigrationConfig) *spacesMigrationPublisher {
	state := cfg.State
	if state == spacesMigrationEnabled {
		state = "waiting"
	}
	return &spacesMigrationPublisher{state: state, wake: make(chan struct{}, 1)}
}

func (p *spacesMigrationPublisher) setState(state string) {
	if p == nil {
		return
	}
	p.mu.Lock()
	p.state = state
	p.mu.Unlock()
}

func (p *spacesMigrationPublisher) State() string {
	if p == nil {
		return "disabled"
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.state
}

func (s *Server) spacesMigrationRoutine(ctx context.Context) {
	if s.config.SpacesMigration.State != spacesMigrationEnabled {
		return
	}
	var startAt time.Time
	for {
		var err error
		if startAt, err = s.spacesMigrationStart(ctx, time.Now()); err == nil {
			break
		}
		if ctx.Err() != nil {
			return
		}
		s.logger.Error("spaces migration could not start, will retry", "error", err)
		if !s.spacesMigrationSleep(ctx, spacesMigrationPollInterval) {
			return
		}
	}
	s.logger.Info("spaces migration publisher started", "publishStartAt", startAt)

	var backoffs int
	var backoffUntil time.Time
	for {
		var delay time.Duration
		if now := time.Now(); now.Before(backoffUntil) {
			s.spacesMigration.setState("backoff")
			delay = backoffUntil.Sub(now)
		} else {
			var err error
			delay, err = s.spacesMigrationStep(ctx, startAt, now)
			switch {
			case err != nil && ctx.Err() != nil:
				return
			case isPlcPushback(err):
				backoffs++
				delay = spacesMigrationBackoff(backoffs, spacesMigrationBackoffBase, spacesMigrationBackoffCap)
				backoffUntil = now.Add(delay)
				s.logger.Warn("plc pushed back, spaces migration backing off", "for", delay, "error", err)
			case err != nil:
				s.logger.Error("spaces migration step failed, will retry", "error", err)
				delay = spacesMigrationPollInterval
			default:
				backoffs = 0
			}
		}
		if !s.spacesMigrationSleep(ctx, delay) {
			return
		}
	}
}

// spacesMigrationSleep waits, returning early when an account is prioritized
// and false when ctx is done.
func (s *Server) spacesMigrationSleep(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-s.spacesMigration.wake:
	case <-t.C:
	}
	return true
}

// spacesMigrationStart returns when publishing starts. The first call seeds a
// row for every account and picks the start at random within the window,
// both saved so that a restart keeps them.
func (s *Server) spacesMigrationStart(ctx context.Context, now time.Time) (time.Time, error) {
	var state models.SpacesMigrationState
	err := s.db.Client().WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		var rows []models.SpacesMigrationState
		if err := tx.Where("id = ?", spacesMigrationStateRowID).Limit(1).Find(&rows).Error; err != nil {
			return err
		}
		if len(rows) == 1 {
			state = rows[0]
			return nil
		}
		// Accounts created before this have no row, and their keys may
		// not be published. Each is checked against its DID document.
		if err := tx.Exec(`INSERT INTO spaces_migrations (did, attempts, next_attempt_at, priority)
			SELECT did, 0, ?, 0 FROM repos
			WHERE did NOT IN (SELECT did FROM spaces_migrations)`, now).Error; err != nil {
			return err
		}
		state = models.SpacesMigrationState{
			ID:             spacesMigrationStateRowID,
			PublishStartAt: now.Add(spacesMigrationJitter(s.config.SpacesMigration.JitterWindow)),
		}
		return tx.Create(&state).Error
	})
	return state.PublishStartAt, err
}

// spacesMigrationStep publishes the next due account, returning how long to
// wait before the next step. Prioritized accounts go first, skip the start
// delay and don't wait for the interval.
func (s *Server) spacesMigrationStep(ctx context.Context, startAt, now time.Time) (time.Duration, error) {
	beforeStart := now.Before(startAt)
	row, err := s.claimDueSpacesMigration(ctx, now, 1)
	priority := row != nil
	if err == nil && row == nil && !beforeStart {
		row, err = s.claimDueSpacesMigration(ctx, now, 0)
	}
	if err != nil {
		return 0, err
	}
	if row == nil {
		if beforeStart {
			s.spacesMigration.setState("waiting")
			return min(spacesMigrationPollInterval, startAt.Sub(now)), nil
		}
		s.spacesMigration.setState("idle")
		return spacesMigrationPollInterval, nil
	}
	s.spacesMigration.setState("running")

	db := s.db.Client().WithContext(ctx).Model(&models.SpacesMigration{}).Where("did = ?", row.Did)
	repo, err := s.getRepoActorByDid(ctx, row.Did)
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return 0, db.Delete(&models.SpacesMigration{}).Error
	}
	if err != nil {
		return 0, err
	}
	if repo.Repo.Deactivated {
		// Parked until activateAccount
		return 0, db.Update("next_attempt_at", nil).Error
	}

	reason, err := s.publishAccountKemKey(ctx, &repo.Repo)
	if err != nil {
		if isPlcPushback(err) {
			return 0, err
		}
		attempts := row.Attempts + 1
		s.logger.Warn("failed to publish kem key, will retry", "did", row.Did, "attempts", attempts, "error", err)
		return s.config.SpacesMigration.PublishInterval, db.Updates(map[string]any{
			"attempts":        attempts,
			"last_error":      err.Error(),
			"next_attempt_at": now.Add(spacesMigrationBackoff(attempts, spacesMigrationRetryBase, spacesMigrationRetryCap)),
		}).Error
	}
	update := map[string]any{"last_error": nil}
	if reason != "" {
		s.logger.Info("kem key is unpublishable", "did", row.Did, "reason", reason)
		update["unpublishable_reason"] = reason
	} else {
		s.logger.Info("published kem key", "did", row.Did)
		update["kem_published_at"] = time.Now()
	}
	if err := db.Updates(update).Error; err != nil {
		return 0, err
	}
	if priority {
		return 0, nil
	}
	return s.config.SpacesMigration.PublishInterval, nil
}

func (s *Server) claimDueSpacesMigration(ctx context.Context, now time.Time, priority int) (*models.SpacesMigration, error) {
	var rows []models.SpacesMigration
	err := s.db.Client().WithContext(ctx).
		Where("kem_published_at IS NULL AND unpublishable_reason IS NULL AND priority = ? AND next_attempt_at <= ?", priority, now).
		Order("next_attempt_at").Limit(1).Find(&rows).Error
	if err != nil || len(rows) == 0 {
		return nil, err
	}
	return &rows[0], nil
}

// publishAccountKemKey publishes an account's KEM key in its DID document and
// emits #identity, or returns why this host can't publish it. Every step can
// be repeated, so a run cut short at any point is completed by the next:
//
//  1. Store a key if the account has none. It is stored before it can be
//     published.
//  2. Read the current DID document from its source. If it lists the key
//     already, skip to 4.
//  3. Publish it, if this host can.
//  4. Emit #identity.
func (s *Server) publishAccountKemKey(ctx context.Context, repo *models.Repo) (string, error) {
	if repo.KemKey == nil {
		k, _, err := newKemKey()
		if err != nil {
			return "", err
		}
		if err := s.db.Client().WithContext(ctx).Model(&models.Repo{}).
			Where("did = ? AND kem_key IS NULL", repo.Did).
			Update("kem_key", k.Bytes()).Error; err != nil {
			return "", err
		}
		r, err := s.getRepoActorByDid(ctx, repo.Did)
		if err != nil {
			return "", err
		}
		repo = &r.Repo
	}
	kemDidKey, err := accountKemDIDKey(*repo)
	if err != nil {
		return "", err
	}
	signingKey, err := atcrypto.ParsePrivateK256(repo.SigningKey)
	if err != nil {
		return "", err
	}
	signingPub := signingKey.PublicKey()

	if strings.HasPrefix(repo.Did, "did:plc:") {
		reason, err := s.publishPlcKemKey(ctx, repo.Did, kemDidKey, signingPub.DIDKey())
		if err != nil || reason != "" {
			return reason, err
		}
	} else {
		doc, err := s.passport.FetchDoc(context.WithValue(ctx, "skip-cache", true), repo.Did)
		if err != nil {
			return "", err
		}
		if !slices.ContainsFunc(doc.VerificationMethods, func(m identity.DidDocVerificationMethod) bool {
			return (m.Id == "#atproto_kem" || m.Id == repo.Did+"#atproto_kem") && "did:key:"+m.PublicKeyMultibase == kemDidKey
		}) {
			return unpublishableDidWeb, nil
		}
	}

	if err := s.passport.BustDoc(ctx, repo.Did); err != nil {
		s.logger.Warn("error busting did doc", "did", repo.Did, "error", err)
	}
	s.evtman.AddEvent(ctx, &firehose.Event{
		RepoIdentity: &comatproto.SyncSubscribeRepos_Identity{
			DID:  repo.Did,
			Seq:  time.Now().UnixMicro(), // TODO: no
			Time: httpclient.FormatISO8601(time.Now()),
		},
	})
	return "", nil
}

// publishPlcKemKey adds the key to a did:plc document unless it lists it
// already, or returns why this host can't.
func (s *Server) publishPlcKemKey(ctx context.Context, did, kemDidKey, signingDidKey string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, spacesMigrationPlcTimeout)
	defer cancel()
	lastOp, lastCid, err := s.plcClient.GetLastOp(ctx, did)
	if err != nil {
		return "", err
	}
	// A tombstone carries no rotation keys
	if len(lastOp.RotationKeys) == 0 {
		return unpublishableTombstoned, nil
	}
	if lastOp.VerificationMethods["atproto_kem"] == kemDidKey {
		return "", nil
	}
	rotationKey, err := s.plcClient.RotationKeyDID()
	if err != nil {
		return "", err
	}
	if !slices.Contains(lastOp.RotationKeys, rotationKey) {
		return unpublishableRotationKey, nil
	}
	// The document naming our signing key means we host the account. Its
	// service endpoint may not match ours exactly, e.g. an alias of this host.
	if lastOp.VerificationMethods["atproto"] != signingDidKey {
		return unpublishableSigningKey, nil
	}
	methods := make(map[string]string, len(lastOp.VerificationMethods)+1)
	for k, v := range lastOp.VerificationMethods {
		methods[k] = v
	}
	methods["atproto_kem"] = kemDidKey
	op := plc.Operation{
		Type:                "plc_operation",
		VerificationMethods: methods,
		RotationKeys:        lastOp.RotationKeys,
		AlsoKnownAs:         lastOp.AlsoKnownAs,
		Services:            lastOp.Services,
		Prev:                &lastCid,
	}
	// SignOp signs with the PDS rotation key; its key argument is unused.
	if err := s.plcClient.SignOp((*atcrypto.K256PrivateKey)(nil), &op); err != nil {
		return "", err
	}
	return "", s.plcClient.SendOperation(ctx, did, &op)
}

// registerSpacesMigration records a new account. One whose genesis operation
// published its key needs nothing. One that brought its DID is published once
// activated.
func registerSpacesMigration(ctx context.Context, tx *db.DB, did string, deactivated bool) error {
	var next *time.Time
	if !deactivated {
		now := time.Now()
		next = &now
	}
	row := models.SpacesMigration{Did: did, NextAttemptAt: next}
	return tx.Create(ctx, &row, []clause.Expression{clause.OnConflict{UpdateAll: true}}).Error
}

// unparkSpacesMigration makes an activated account's key due. The caller wakes
// the publisher once tx has committed.
func unparkSpacesMigration(ctx context.Context, tx *db.DB, did string) error {
	// As in deleteAccountSpaces: the server runs without the space tables if
	// it couldn't make them.
	if exists, err := tx.HasTable(ctx, &models.SpacesMigration{}); err != nil || !exists {
		return err
	}
	return tx.Client().WithContext(ctx).Model(&models.SpacesMigration{}).
		Where("did = ? AND next_attempt_at IS NULL", did).
		Update("next_attempt_at", time.Now()).Error
}

// bumpSpacesMigration publishes an account's key ahead of others and before
// the start delay, e.g. once it grants an app access to spaces.
func (s *Server) bumpSpacesMigration(ctx context.Context, did string) error {
	res := s.db.Client().WithContext(ctx).Model(&models.SpacesMigration{}).
		Where("did = ? AND kem_published_at IS NULL AND unpublishable_reason IS NULL AND next_attempt_at IS NOT NULL", did).
		Updates(map[string]any{"priority": 1, "next_attempt_at": time.Now()})
	if res.Error == nil && res.RowsAffected > 0 {
		s.wakeSpacesMigration()
	}
	return res.Error
}

func (s *Server) wakeSpacesMigration() {
	if s.spacesMigration == nil {
		return
	}
	select {
	case s.spacesMigration.wake <- struct{}{}:
	default:
	}
}

// spacesMigrationProgress is what _health says about the migration. Without a summary
// the accounts haven't been counted yet.
type spacesMigrationProgress struct {
	Publisher string `json:"publisher"`
	*spacesMigrationSummary
}

type spacesMigrationSummary struct {
	Total          int64 `json:"total"`
	StoresMigrated int64 `json:"storesMigrated"`
	KeysPublished  int64 `json:"keysPublished"`
	Unpublishable  int64 `json:"unpublishable"`
	Deactivated    int64 `json:"deactivated"`
	Failing        int64 `json:"failing"`
	SweepFailing   int64 `json:"sweepFailing"`
}

const (
	// healthCountsAge is how old the numbers in _health can be. Counting goes
	// through all accounts, and anybody can ask.
	healthCountsAge = 5 * time.Second
	// healthCountsWait is how long _health waits for new ones. A disk may need far
	// longer after a start, and whoever checks the server's health doesn't wait for that.
	healthCountsWait = time.Second
)

// healthCounts keeps the last numbers for _health.
type healthCounts struct {
	mu       sync.Mutex
	at       time.Time
	sum      *spacesMigrationSummary // nil if there are none
	err      error                   // why, if counting failed
	counting chan struct{}           // closed after the count under way; nil without one. There is one however many ask.
}

// spacesMigrationProgress returns the last numbers if counting takes longer than
// healthCountsWait, and none if there are no last ones.
func (s *Server) spacesMigrationProgress(ctx context.Context) (*spacesMigrationProgress, error) {
	c := &s.healthCounts
	c.mu.Lock()
	if c.counting == nil && time.Since(c.at) >= healthCountsAge {
		done := make(chan struct{})
		c.counting = done
		go func() { // it goes on when the request ends, or no count would ever get done
			sum, err := s.countSpacesMigration(context.WithoutCancel(ctx))
			c.mu.Lock()
			defer c.mu.Unlock()
			c.sum, c.err, c.counting = sum, err, nil
			if err == nil {
				c.at = time.Now()
			}
			close(done)
		}()
	}
	counting := c.counting
	c.mu.Unlock()
	if counting != nil {
		select {
		case <-counting:
		case <-time.After(healthCountsWait):
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.err != nil {
		return nil, c.err
	}
	return &spacesMigrationProgress{Publisher: s.spacesMigration.State(), spacesMigrationSummary: c.sum}, nil
}

func (s *Server) countSpacesMigration(ctx context.Context) (*spacesMigrationSummary, error) {
	var sum spacesMigrationSummary
	db := s.db.Client().WithContext(ctx)
	var pending int64
	counts := []struct {
		n     *int64
		model any
		where string
	}{
		{&sum.Total, &models.Repo{}, "1 = 1"},
		{&pending, &models.SpacesMigration{}, "kem_published_at IS NULL"},
		{&sum.Unpublishable, &models.SpacesMigration{}, "kem_published_at IS NULL AND unpublishable_reason IS NOT NULL"},
		{&sum.Deactivated, &models.SpacesMigration{}, "kem_published_at IS NULL AND unpublishable_reason IS NULL AND next_attempt_at IS NULL"},
		{&sum.Failing, &models.SpacesMigration{}, "kem_published_at IS NULL AND unpublishable_reason IS NULL AND attempts > 0"},
	}
	for _, c := range counts {
		if err := db.Model(c.model).Where(c.where).Count(c.n).Error; err != nil {
			return nil, err
		}
	}
	// Every account's space data is in this database, so none has a store
	// to migrate.
	sum.StoresMigrated = sum.Total
	sum.KeysPublished = sum.Total - pending
	return &sum, nil
}

// grantsSpaceAccess reports whether an OAuth scope, with its permission sets
// expanded, holds a space: permission.
func grantsSpaceAccess(scope string) bool {
	return slices.ContainsFunc(strings.Fields(scope), func(p string) bool {
		return scopes.ParseSpacePermission(p) != nil
	})
}

func isPlcPushback(err error) bool {
	var se *plc.StatusError
	if errors.As(err, &se) {
		return se.StatusCode == 429 || se.StatusCode >= 500
	}
	return errors.Is(err, context.DeadlineExceeded)
}

// spacesMigrationBackoff is base × 2^attempts capped at max, then jittered by
// up to ±20%.
func spacesMigrationBackoff(attempts int, base, max time.Duration) time.Duration {
	d := max
	if attempts < 32 && base<<attempts < max && base<<attempts > 0 {
		d = base << attempts
	}
	return time.Duration(float64(d) * (1 + (rand.Float64()*2-1)*0.2))
}

func spacesMigrationJitter(window time.Duration) time.Duration {
	if window <= 0 {
		return 0
	}
	return rand.N(window)
}
