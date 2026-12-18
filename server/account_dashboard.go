package server

import (
	"context"
	"math"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	cache "github.com/go-pkgz/expirable-cache/v3"
	"github.com/haileyok/cocoon/internal/db"
	"github.com/haileyok/cocoon/models"
	"github.com/haileyok/cocoon/oauth/client"
	"github.com/haileyok/cocoon/oauth/constants"
	"github.com/haileyok/cocoon/oauth/provider"
	"github.com/hako/durafmt"
)

const (
	// clientLookupTimeout bounds how long the account page waits on client
	// metadata. Apps that don't answer in time are shown by their hostname.
	clientLookupTimeout = 2 * time.Second

	clientDisplayTTL       = 30 * time.Minute
	clientDisplayFailedTTL = 2 * time.Minute

	// maxOauthSessionLifetime and maxOauthRefreshLifetime are the longest
	// lifetimes any client gets. Tokens older than these can never be used.
	maxOauthSessionLifetime = constants.ConfidentialClientSessionLifetime
	maxOauthRefreshLifetime = constants.ConfidentialClientRefreshLifetime

	oauthTokenCleanupInterval = time.Hour

	// authorizationRequestPruneDelay is how long an authorization request is
	// kept after it expires. The reference PDS keeps one 10 minutes
	// (removeOldExpiredQB), so someone who comes back to an expired sign-in
	// is told it expired, rather than that it doesn't exist.
	authorizationRequestPruneDelay = 10 * time.Minute

	// authorizationRequestCleanupInterval is how often the expired ones are
	// looked for while there may be some.
	authorizationRequestCleanupInterval = time.Minute
)

// Variables so tests can change them.
var (
	// authorizationRequestPruneBatchSize is the most authorization requests
	// one prune statement deletes.
	authorizationRequestPruneBatchSize = 1000
	// authorizationRequestPrunePause is the wait between full batches. A
	// SQLite write that finds the database locked sleeps up to 100ms before
	// it tries again, so with no pause, other writes could wait out the
	// whole prune and fail at the busy timeout.
	authorizationRequestPrunePause = 100 * time.Millisecond
)

// pruneAuthorizationRequestsBatchSQL deletes one batch of authorization
// requests that expired before the cutoff. The batch is picked in expires_at
// order, so it is read off the expires_at index and stops at the cutoff, and
// deleted by id, the primary key on SQLite and the primary key's first
// column on Postgres. Postgres stores expires_at as a timestamptz and
// compares it exactly.
const pruneAuthorizationRequestsBatchSQL = "DELETE FROM oauth_authorization_requests WHERE id IN (" +
	"SELECT id FROM oauth_authorization_requests WHERE expires_at < ? ORDER BY expires_at LIMIT ?)"

// pruneAuthorizationRequestsBatchSQLite is the batch for SQLite, which stores
// expires_at as text. Cocoon writes it in UTC (see sqliteDriver), but rows
// from earlier versions have the server's local zone with its offset, as in
// "2026-11-01 01:10:00.5-05:00", and a rollback brings more of them.
// A text comparison misorders times written at different offsets. After
// clocks go back, a request that expires at 01:10 EST sorts before a cutoff
// of 01:50 EDT, 20 minutes earlier, and a server moved from
// America/Los_Angeles to UTC sees every request written before the move as
// hours older than it is. So the batch
// keeps the text range, which the expires_at index serves, and also
// compares julianday values, which SQLite computes from the text and its
// offset, to the millisecond. A request that has not expired fails that
// test whatever its offset. One that has expired and was written at a
// later-sorting offset falls outside the text range for up to the
// difference between the offsets, and is deleted when the range reaches it.
const pruneAuthorizationRequestsBatchSQLite = "DELETE FROM oauth_authorization_requests WHERE id IN (" +
	"SELECT id FROM oauth_authorization_requests WHERE expires_at < ? AND julianday(expires_at) < julianday(?) " +
	"ORDER BY expires_at LIMIT ?)"

// pruneAuthorizationRequestsBatch is the statement that deletes one batch of
// at most limit requests that expired before cutoff, and its arguments.
func (s *Server) pruneAuthorizationRequestsBatch(cutoff time.Time, limit int) (string, []any) {
	if s.db.Client().Dialector.Name() == "sqlite" {
		return pruneAuthorizationRequestsBatchSQLite, []any{cutoff, cutoff, limit}
	}
	return pruneAuthorizationRequestsBatchSQL, []any{cutoff, limit}
}

// accountSession is one signed-in OAuth session shown on the account page.
type accountSession struct {
	ID            uint
	IP            string
	Confidential  bool
	CreatedAt     time.Time
	LastActive    time.Time
	SignedInAgo   string
	LastActiveAgo string
	ExpiresIn     string
}

// accountApp groups the sessions a single OAuth client holds.
type accountApp struct {
	ClientID      string
	Name          string
	Host          string
	URI           string
	Initial       string
	Sessions      []accountSession
	LastActive    time.Time
	LastActiveAgo string
}

type clientDisplay struct {
	Name string
	URI  string
}

// oauthSessionDeadline is when a token stops being refreshable: the earlier
// of the absolute session lifetime and the sliding refresh window.
func oauthSessionDeadline(t provider.OauthToken) time.Time {
	sessionLifetime := constants.PublicClientSessionLifetime
	refreshLifetime := constants.PublicClientRefreshLifetime
	if t.ClientAuth.Method != "none" {
		sessionLifetime = constants.ConfidentialClientSessionLifetime
		refreshLifetime = constants.ConfidentialClientRefreshLifetime
	}
	deadline := t.CreatedAt.Add(sessionLifetime)
	if refresh := t.UpdatedAt.Add(refreshLifetime); refresh.Before(deadline) {
		deadline = refresh
	}
	return deadline
}

// liveOauthTokens returns the account's OAuth tokens that can still be
// refreshed. The query only reads rows that could possibly be live, so the
// cost tracks active sessions rather than every session ever issued.
func (s *Server) liveOauthTokens(ctx context.Context, did string, sessionVersion int64, now time.Time) ([]provider.OauthToken, error) {
	var tokens []provider.OauthToken
	if err := s.db.Raw(ctx,
		"SELECT * FROM oauth_tokens WHERE sub = ? AND session_version = ? AND created_at > ? AND updated_at > ? ORDER BY updated_at DESC",
		nil, did, sessionVersion, now.Add(-maxOauthSessionLifetime), now.Add(-maxOauthRefreshLifetime),
	).Scan(&tokens).Error; err != nil {
		return nil, err
	}

	live := tokens[:0]
	for _, t := range tokens {
		if now.Before(oauthSessionDeadline(t)) {
			live = append(live, t)
		}
	}
	return live, nil
}

func clientHost(clientID string) string { return client.Host(clientID) }

func (s *Server) clientDisplayCache() cache.Cache[string, clientDisplay] {
	s.clientDisplayOnce.Do(func() {
		s.clientDisplays = cache.NewCache[string, clientDisplay]().WithLRU().WithMaxKeys(1000)
	})
	return s.clientDisplays
}

// describeClients resolves display details for each client ID at most once,
// in parallel, and never waits longer than clientLookupTimeout overall.
func (s *Server) describeClients(ctx context.Context, clientIDs []string) map[string]clientDisplay {
	out := make(map[string]clientDisplay, len(clientIDs))
	c := s.clientDisplayCache()

	var missing []string
	for _, id := range clientIDs {
		if d, ok := c.Get(id); ok {
			out[id] = d
		} else {
			missing = append(missing, id)
		}
	}
	if len(missing) == 0 || s.oauthProvider == nil {
		for _, id := range missing {
			out[id] = clientDisplay{}
		}
		return out
	}

	ctx, cancel := context.WithTimeout(ctx, clientLookupTimeout)
	defer cancel()

	var mu sync.Mutex
	var wg sync.WaitGroup
	for _, id := range missing {
		wg.Add(1)
		go func(id string) {
			defer wg.Done()
			d := clientDisplay{}
			ttl := clientDisplayFailedTTL
			if md, err := s.oauthProvider.ClientManager.GetMetadata(ctx, id); err == nil {
				d = clientDisplay{Name: strings.TrimSpace(md.ClientName), URI: md.ClientURI}
				ttl = clientDisplayTTL
			}
			c.Set(id, d, ttl)
			mu.Lock()
			out[id] = d
			mu.Unlock()
		}(id)
	}
	wg.Wait()
	return out
}

func shortDuration(d time.Duration) string {
	if d < time.Minute {
		return "just now"
	}
	return durafmt.Parse(d).LimitFirstN(1).String()
}

// safeClientURI only links to web pages, so a client can't smuggle a
// javascript: URL onto the account page.
func safeClientURI(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return ""
	}
	return u.String()
}

// loadAccountApps returns the account's live OAuth sessions grouped by app,
// most recently used first.
func (s *Server) loadAccountApps(ctx context.Context, repo *models.RepoActor, now time.Time) ([]accountApp, error) {
	tokens, err := s.liveOauthTokens(ctx, repo.Repo.Did, repo.SessionVersion, now)
	if err != nil {
		return nil, err
	}

	byClient := map[string]*accountApp{}
	var order []string
	for _, t := range tokens {
		app, ok := byClient[t.ClientId]
		if !ok {
			app = &accountApp{ClientID: t.ClientId, Host: clientHost(t.ClientId)}
			byClient[t.ClientId] = app
			order = append(order, t.ClientId)
		}
		app.Sessions = append(app.Sessions, accountSession{
			ID:            t.ID,
			IP:            t.Ip,
			Confidential:  t.ClientAuth.Method != "none",
			CreatedAt:     t.CreatedAt,
			LastActive:    t.UpdatedAt,
			SignedInAgo:   shortDuration(now.Sub(t.CreatedAt)),
			LastActiveAgo: shortDuration(now.Sub(t.UpdatedAt)),
			ExpiresIn:     durafmt.Parse(oauthSessionDeadline(t).Sub(now)).LimitFirstN(1).String(),
		})
		if t.UpdatedAt.After(app.LastActive) {
			app.LastActive = t.UpdatedAt
		}
	}

	displays := s.describeClients(ctx, order)
	apps := make([]accountApp, 0, len(order))
	for _, id := range order {
		app := byClient[id]
		d := displays[id]
		app.Name = d.Name
		if app.Name == "" {
			app.Name = app.Host
		}
		app.URI = safeClientURI(d.URI)
		for _, r := range app.Name {
			app.Initial = strings.ToUpper(string(r))
			break
		}
		app.LastActiveAgo = shortDuration(now.Sub(app.LastActive))
		apps = append(apps, *app)
	}
	sort.SliceStable(apps, func(i, j int) bool { return apps[i].LastActive.After(apps[j].LastActive) })
	return apps, nil
}

// The conditions for a session that can never be used again: it is past every
// lifetime, or was signed in before the account's current session version (a
// password reset or "sign out everywhere").
const (
	oauthTokenTooOld  = "(created_at < ? OR updated_at < ?)"
	oauthTokenRevoked = "session_version < (SELECT r.session_version FROM repos r WHERE r.did = oauth_tokens.sub)"
)

const (
	// oauthPruneIDs is how many session IDs pruneOauthTokens looks at with one
	// query, and oauthPruneBatchSize the most rows that one statement deletes.
	oauthPruneIDs       = 1000
	oauthPruneBatchSize = 1000
)

// pruneOauthTokens deletes the OAuth sessions that can never be used again, and
// returns how many. It also deletes the used refresh tokens of sessions that no
// longer exist: they only serve to notice a replay while the session does, and
// several paths revoke a session by deleting just its row.
//
// To find them it has to look at every session, so it does that without the
// write lock, a range of IDs at a time. A session can be refreshed in the
// meantime, so what is deleted is checked again.
func (s *Server) pruneOauthTokens(ctx context.Context, now time.Time) (int64, error) {
	var ids struct{ Oldest, OldestUsed, Newest, NewestUsed *int64 }
	if err := s.db.Raw(ctx, `SELECT (SELECT MIN(id) FROM oauth_tokens) AS oldest, (SELECT MAX(id) FROM oauth_tokens) AS newest,
		(SELECT MIN(oauth_token_id) FROM oauth_used_refresh_tokens) AS oldest_used,
		(SELECT MAX(oauth_token_id) FROM oauth_used_refresh_tokens) AS newest_used`, nil).Scan(&ids).Error; err != nil {
		return 0, err
	}
	first, last := int64(math.MaxInt64), int64(0)
	for _, id := range []*int64{ids.Oldest, ids.OldestUsed, ids.Newest, ids.NewestUsed} {
		if id != nil {
			first, last = min(first, *id), max(last, *id)
		}
	}
	lifetimes := []any{now.Add(-maxOauthSessionLifetime), now.Add(-maxOauthRefreshLifetime)}

	var total int64
	for ; first <= last; first += oauthPruneIDs {
		end := first + oauthPruneIDs
		var dead []int64
		// Not one condition: the first half reads the sessions from the disk in
		// one go, and the second then looks up their accounts all over it.
		if err := s.db.Raw(ctx, "SELECT id FROM oauth_tokens WHERE id >= ? AND id < ? AND "+oauthTokenTooOld+
			" UNION SELECT id FROM oauth_tokens WHERE id >= ? AND id < ? AND "+oauthTokenRevoked, nil,
			first, end, lifetimes[0], lifetimes[1], first, end).Scan(&dead).Error; err != nil {
			return total, err
		}
		if len(dead) > 0 {
			if _, err := deleteInSteps(ctx, s.db, oauthPruneBatchSize, func(tx *db.DB, n int) (int64, error) {
				n = min(n, len(dead))
				if n == 0 {
					return 0, nil
				}
				res := tx.Exec(ctx, "DELETE FROM oauth_tokens WHERE id IN ? AND ("+oauthTokenTooOld+" OR "+oauthTokenRevoked+")", nil,
					dead[:n], lifetimes[0], lifetimes[1])
				dead = dead[n:]
				total += res.RowsAffected
				return int64(n), res.Error
			}); err != nil {
				return total, err
			}
		}

		var gone []int64
		if err := s.db.Raw(ctx, `SELECT oauth_token_id FROM oauth_used_refresh_tokens WHERE oauth_token_id >= ? AND oauth_token_id < ?
			EXCEPT SELECT id FROM oauth_tokens WHERE id >= ? AND id < ?`, nil, first, end, first, end).Scan(&gone).Error; err != nil {
			return total, err
		}
		if err := s.deleteUsedRefreshTokens(ctx, gone); err != nil {
			return total, err
		}
	}
	return total, nil
}

// deleteUsedRefreshTokens deletes the used refresh tokens of the sessions,
// except those of a session that exists.
func (s *Server) deleteUsedRefreshTokens(ctx context.Context, sessions []int64) error {
	if len(sessions) == 0 {
		return nil
	}
	_, err := deleteInSteps(ctx, s.db, oauthPruneBatchSize, func(tx *db.DB, n int) (int64, error) {
		res := tx.Exec(ctx, `DELETE FROM oauth_used_refresh_tokens WHERE token_hash IN
			(SELECT u.token_hash FROM oauth_used_refresh_tokens u WHERE u.oauth_token_id IN ?
			AND NOT EXISTS (SELECT 1 FROM oauth_tokens t WHERE t.id = u.oauth_token_id) LIMIT ?)`, nil, sessions, n)
		return res.RowsAffected, res.Error
	})
	return err
}

// pruneOauthAuthorizationRequests deletes authorization requests that can no
// longer be used: those that expired more than authorizationRequestPruneDelay
// before now. Abandoned requests are otherwise never deleted, and anyone can
// create them through PAR.
//
// expires_at is the deadline in every state of a request. PAR sets it
// ParExpiresIn ahead. Before consent, each authorize page view moves it
// ParExpiresIn ahead, and consent issues the code and moves it
// AuthorizationInactivityTimeout ahead for the exchange. Past expires_at the
// authorize page and consent refuse the request, and the token endpoint
// refuses its code, answering just as for an unknown code. Neither extension
// can revive an expired request: each runs only after the handler has found
// the request unexpired, and neither applies once a code is issued. So once
// expired, with a code or without, a request is only ever shown as expired
// or rejected, and the delay keeps it for that.
//
// It deletes in batches, each its own statement, so a large backlog never
// holds the SQLite write lock for long, and pauses between them so other
// writes get in.
func (s *Server) pruneOauthAuthorizationRequests(ctx context.Context, now time.Time) (int64, error) {
	cutoff := now.Add(-authorizationRequestPruneDelay)
	var n int64
	for {
		query, args := s.pruneAuthorizationRequestsBatch(cutoff, authorizationRequestPruneBatchSize)
		res := s.db.Exec(ctx, query, nil, args...)
		if res.Error != nil {
			return n, res.Error
		}
		n += res.RowsAffected
		if res.RowsAffected < int64(authorizationRequestPruneBatchSize) {
			return n, nil
		}
		pause := time.NewTimer(authorizationRequestPrunePause)
		select {
		case <-ctx.Done():
			pause.Stop()
			return n, ctx.Err()
		case <-pause.C:
		}
	}
}

// authorizationRequestExpires notes that a request expires at t, for the
// cleanup. Call it for every request written or extended.
func (s *Server) authorizationRequestExpires(t time.Time) {
	for {
		last := s.lastRequestExpiry.Load()
		if t.UnixNano() <= last || s.lastRequestExpiry.CompareAndSwap(last, t.UnixNano()) {
			return
		}
	}
}

// authorizationRequestCleanupRoutine deletes authorization requests at the
// first tick after they have been expired for authorizationRequestPruneDelay.
// Anyone can add them, so they must not wait for the hourly cleanup. Once the
// last one is gone it leaves the database alone until there is another.
func (s *Server) authorizationRequestCleanupRoutine(ctx context.Context, ticks <-chan time.Time) {
	s.authorizationRequestExpires(time.Now().Add(max(constants.ParExpiresIn, constants.AuthorizationInactivityTimeout))) // an earlier run's
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticks:
			// One interval more than it takes, as a tick can come late.
			if now.UnixNano() > s.lastRequestExpiry.Load()+int64(authorizationRequestPruneDelay+2*authorizationRequestCleanupInterval) {
				continue
			}
			if _, err := s.pruneOauthAuthorizationRequests(ctx, now); err != nil && ctx.Err() == nil {
				s.logger.Error("pruning expired oauth authorization requests", "error", err)
			}
		}
	}
}

func (s *Server) oauthTokenCleanupRoutine(ctx context.Context) {
	run := func() {
		now := time.Now()
		n, err := s.pruneOauthTokens(ctx, now)
		if n > 0 {
			s.logger.Info("pruned expired oauth tokens", "count", n)
		}
		if err != nil && ctx.Err() == nil {
			s.logger.Error("pruning expired oauth tokens", "error", err)
		}

		n, err = s.pruneOauthAuthorizationRequests(ctx, now)
		if n > 0 {
			s.logger.Info("pruned expired oauth authorization requests", "count", n)
		}
		if err != nil && ctx.Err() == nil {
			s.logger.Error("pruning expired oauth authorization requests", "error", err)
		}
	}

	run()
	ticker := time.NewTicker(oauthTokenCleanupInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			run()
		}
	}
}
