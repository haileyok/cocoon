package server

import (
	"context"
	"crypto/sha256"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/haileyok/cocoon/internal/untrusted"
	"github.com/haileyok/cocoon/internal/xrpc"
	"github.com/haileyok/cocoon/oauth/client"
	"github.com/labstack/echo/v4"
)

// Password sign-in limits, as in the reference PDS's createSession: per
// identifier and client IP, 30 attempts every five minutes and 300 a day.
var loginLimits = []rateLimit{
	{5 * time.Minute, 30},
	{24 * time.Hour, 300},
}

// loginClientLimits caps one client's password attempts across all
// identifiers at 2000 an hour. As for the other client limits, an IPv6
// client is counted by its /64, and its /48 gets siteLimitFactor times that:
// 16,000 an hour.
//
// It bounds how fast clients working together can fill the per-identifier
// day pool with hot keys (see loginDayHotAt), which takes defaultPoolKeys ×
// 30 = 3M attempts within a day. In any 24 hours a host can send at most 25
// × 2000 = 50k, and a /48 400k, so that takes 60 IPv4 hosts or 8 /48s.
//
// There is no five-minute limit like the reference PDS's 3000 per IP across
// all routes: under 2000 an hour it could never apply to a host, and
// allowClient would count the /48 in it alone, which would let one /48 send
// 8 × 3000 every five minutes, enough to fill the day pool in about ten
// hours. The cost of an hourly limit falls on neighbours: one who spends it
// shuts everyone on the same address or /64 out of password sign-in until
// the hour ends, and one who spends it from 8 or more /64s, everyone in the
// /48.
var loginClientLimits = limitRule{limits: []rateLimit{{time.Hour, 2000}}}

// maxLoginIdentifierBytes is the longest sign-in identifier worth looking up:
// the longest DID (2048 bytes, as in the reference PDS's DID syntax and
// atmos.ParseDID). Handles are at most 253 bytes and emails 254. Callers
// refuse longer identifiers before the limiter, as no account has one.
const maxLoginIdentifierBytes = 2048

// loginKeyBytes is the length of a per-identifier key: a truncated SHA-256,
// so a key costs the same however long the identifier.
const loginKeyBytes = 16

// loginDayHotAt is how many attempts in its day window make a per-identifier
// key hot: the five-minute limit. The day pool evicts hot keys only when no
// cold key is left. Under plain LRU, hosts working together could push a
// guesser's key out with fresh identifiers, one attempt each, and get the
// day's 300 guesses again each time (ten hosts got 1380 to 1500 a day each).
// Now that takes filling the pool with hot keys, 30 attempts each, or
// guessing fewer than 30 times per key. A lower bar makes flushing cheap
// again: at two, ten hosts sending two attempts per fresh identifier got 900
// a day each.
//
// A guesser who stops at 29 is pushed out by as many fresh identifiers as
// the pool has cold keys: a pool's worth for 29 guesses, until the pool is
// nearly all hot keys. Clients that can keep it so (see loginClientLimits)
// push it out almost for free, and the guesser is then bounded only by the
// five-minute limit: 8640 guesses a day from each host.
var loginDayHotAt = loginLimits[0].limit

// loginLimiter applies loginClientLimits per client, then loginLimits per
// identifier and client, one pool per window, so an attempt is counted in
// every window with room even once another refuses it. An attempt the client
// limit refuses is not counted per identifier. Every pool has the default key
// cap, so the limiter tracks at most 4 × defaultPoolKeys keys (clients' hosts
// and /48s, and the two per-identifier windows): about 100 MB. Evicting a key
// only resets that key's count; the day pool evicts hot keys last (see
// loginDayHotAt).
type loginLimiter struct {
	clients limitPool
	windows [2]limitPool
}

// allow records one password attempt for identifier from the request's
// client IP, and reports whether it is within the limits.
func (l *loginLimiter) allow(e echo.Context, identifier string, now time.Time) bool {
	ip := e.RealIP()
	if st := l.clients.countClient(loginClientLimits, "", ip, now); !st.ok {
		return withinLimit(e, st, now)
	}
	key := loginKey(identifier, ip)
	// Count the attempt in both windows, even if one refuses it.
	five := l.windows[0].count(limitRule{limits: loginLimits[:1]}, key, now)
	day := l.windows[1].count(limitRule{limits: loginLimits[1:], hotAt: loginDayHotAt}, key, now)
	return withinLimit(e, five.tighter(day), now)
}

// loginKey is the per-identifier key for identifier, trimmed and lowercased,
// from the client at ip (its /64 for IPv6).
func loginKey(identifier, ip string) string {
	h := sha256.New()
	h.Write([]byte(strings.ToLower(strings.TrimSpace(identifier))))
	h.Write([]byte{0})
	h.Write([]byte(clientAddressKey(ip)))
	return string(h.Sum(nil)[:loginKeyBytes])
}

// len is the number of keys the limiter tracks.
func (l *loginLimiter) len() int {
	return l.clients.len() + l.windows[0].len() + l.windows[1].len()
}

// deleteAccount is limited per client IP as in the reference PDS: 50 calls
// every five minutes. As for the other client limits, an IPv6 client is
// counted by its /64, and its /48 gets siteLimitFactor times that.
const (
	deleteAccountWindow = 5 * time.Minute
	deleteAccountLimit  = 50
)

var deleteAccountRule = limitRule{limits: []rateLimit{{deleteAccountWindow, deleteAccountLimit}}}

// allowDeleteAccount records one deleteAccount call from the request's client
// IP and reports whether it is within the limit.
func (s *Server) allowDeleteAccount(e echo.Context) bool {
	now := s.limitNow()
	return withinLimit(e, s.deleteAccountLimits.countClient(deleteAccountRule, "", e.RealIP(), now), now)
}

// fetchRule limits how many documents an address can have fetched by requests without
// a login. Such a request names its issuer, or its app, and only that document says
// whether it is genuine. The number is the reference PDS's limit for all requests of an
// address, so nobody gets less than there.
var fetchRule = limitRule{limits: []rateLimit{{5 * time.Minute, 3000}}}

// limitFetches is the context for what comes before e's caller is known. An answer only
// says how the client stands with fetchRule if it is refused by it.
//
// The context can outlive the request, and echo then uses e for another one. So what it
// carries doesn't touch e: the headers are for whoever answers with the error.
func (s *Server) limitFetches(e echo.Context) context.Context {
	ip := e.RealIP()
	return untrusted.LimitFetches(e.Request().Context(), func() error {
		now := s.limitNow()
		st := s.fetchLimits.countClient(fetchRule, "", ip, now)
		if st.ok {
			return nil
		}
		err := errRateLimited()
		err.Headers = func(h http.Header) { st.setHeaders(h, now) }
		return err
	})
}

// tooManyFetches returns the answer that limitFetches gives as an error, if err is that.
func tooManyFetches(err error) error {
	var xe *xrpc.Error
	if errors.As(err, &xe) && xe.Status == http.StatusTooManyRequests {
		return xe
	}
	return nil
}

// Space notification limits, as in the reference PDS's notifyRepoUpdate and
// notifyCredentialsRevoked: per service-auth issuer, 1500 an hour and 10000 a
// day. The endpoints take no session, and a revocation writes up to 100 rows.
var spaceNotifyLimits = [2]rateLimit{
	{time.Hour, 1500},
	{24 * time.Hour, 10000},
}

// spaceNotifyLimiter applies spaceNotifyLimits to one endpoint, one pool per
// window. Each endpoint has its own, as the reference's route limits are per
// method.
type spaceNotifyLimiter struct {
	windows [2]limitPool
}

// allow records one notification from iss and reports whether it is within
// the limits.
func (l *spaceNotifyLimiter) allow(iss string, now time.Time) bool {
	key := spaceNotifyKey(iss)
	ok := true
	for i := range spaceNotifyLimits {
		if !l.windows[i].allow(spaceNotifyRule(i), key, now) {
			ok = false
		}
	}
	return ok
}

// spaceNotifyRule is the rule for window i of spaceNotifyLimits.
func spaceNotifyRule(i int) limitRule {
	return limitRule{limits: spaceNotifyLimits[i : i+1], maxKeys: noKeyCap}
}

// spaceNotifyKey is the budget an issuer draws on: its bare DID, lowercased.
// verifyServiceAuth accepts any #fragment on iss, and a did:web host is
// case-insensitive, so keying on the raw iss would give one signer a fresh
// budget, and a new map entry, per variant.
func spaceNotifyKey(iss string) string {
	did, _, _ := strings.Cut(iss, "#")
	return strings.ToLower(did)
}

func errRateLimited() *xrpc.Error {
	return xrpc.NewError(http.StatusTooManyRequests, "RateLimitExceeded", "Rate Limit Exceeded")
}

func rateLimitExceeded(e echo.Context) error {
	return xrpc.Fail(e, http.StatusTooManyRequests, "RateLimitExceeded", "Rate Limit Exceeded")
}

// What the OAuth endpoints allow. The reference PDS limits only pushed
// authorization requests (PAR), and only with PDS_RATE_LIMITS_ENABLED. These
// always apply, since anyone can have a PAR stored. An IPv6 /48 is allowed
// siteLimitFactor times what an address is.
var (
	// parAddressLimit is for all PARs from one address, counted before
	// anything else. A sign-in takes one or two, so it is enough for the
	// server of the largest app, whose users all sign in from its address.
	parAddressLimit = rateLimit{5 * time.Minute, 3000}
	// parClientLimit is for one app that proved its key, from anywhere, as in
	// the reference. It is no use alone: a domain gives anyone as many apps
	// as they like.
	parClientLimit = rateLimit{5 * time.Minute, 3000}
	// parPublicLimit is for the PARs from one address of apps without a key,
	// which are on their users' devices. Anyone can claim to be one, so they
	// are counted together.
	parPublicLimit = rateLimit{time.Minute, 30}
	// parBytesLimit is for the bytes that PARs from one address leave in the
	// database. An ordinary one leaves about 1 KB, but it can be 100 KB.
	parBytesLimit = rateLimit{5 * time.Minute, 12 << 20}
	// parRenewalLimit is for how often one address may open the page of requests
	// older than renewedFreely. Each time gives the request five more minutes, as
	// in the reference, so this is how many can be kept in the database for good.
	parRenewalLimit = rateLimit{5 * time.Minute, 3000}
	// clientFetchLimit is for the clients' documents that requests from one
	// address have this server fetch, at any of the endpoints. Anyone can ask
	// for any URL. An app that is in use here is fetched every few minutes,
	// however many requests it makes, so there is no limit for those.
	clientFetchLimit = rateLimit{time.Minute, 60}
)

// renewedFreely is how old a pushed authorization request can get before opening
// its page counts. A sign-in opens it twice or more, and is mostly over by then,
// so a whole school can sign in from one address.
const renewedFreely = 10 * time.Minute

// oauthLimiterMaxKeys caps the addresses (IPv4) and /64s (IPv6) each OAuth
// limiter tracks, and separately the /48s, about 200 bytes each. At the cap
// the least recently used key is evicted rather than a new address refused:
// a single /48 holds 65k /64s, so failing closed would let one host refuse
// every address it had not seen recently. Cycling through more /64s than the
// cap resets each one's count, but every /64 is also counted against its
// /48. The limits of a pool, three at most, share its /48 tier, so resetting
// a /48's count by eviction would take a third of the cap in other /48s
// (33.4k), each counted for all of them.
const oauthLimiterMaxKeys = 100_000

// parLimiterMaxClients caps the apps that are tracked. Whoever has a key for
// this many can do without having their counts reset.
const parLimiterMaxClients = 10_000

// oauthLimiter counts for the limits above. The windows of a pool's rules are
// the same length. Apps, which anyone can have many of, have a pool of their
// own, so that they don't push out addresses.
type oauthLimiter struct {
	minute, parAddresses, parClients limitPool
}

// allow counts one event for what from the client at ip, for a limit per
// minute.
func (l *oauthLimiter) allow(limit rateLimit, what, ip string, now time.Time) bool {
	return l.minute.allowClient(limitRule{limits: []rateLimit{limit}, maxKeys: oauthLimiterMaxKeys}, what+"-", ip, now)
}

func (l *oauthLimiter) allowPar(ip string, now time.Time) bool {
	return l.parAddresses.allowClient(limitRule{limits: []rateLimit{parAddressLimit}, maxKeys: oauthLimiterMaxKeys}, "par-", ip, now)
}

// allowRenewal counts an opened page that gives an old request more time.
func (l *oauthLimiter) allowRenewal(ip string, now time.Time) bool {
	return l.parAddresses.allowClient(limitRule{limits: []rateLimit{parRenewalLimit}, maxKeys: oauthLimiterMaxKeys}, "renewal-", ip, now)
}

// allowStored counts a PAR that is about to be stored as size bytes, for the
// app with clientID if it proved its key.
func (l *oauthLimiter) allowStored(clientID string, provedKey bool, size int, ip string, now time.Time) bool {
	if provedKey {
		id := sha256.Sum256([]byte(clientID)) // which can be long
		if !l.parClients.allow(limitRule{limits: []rateLimit{parClientLimit}, maxKeys: parLimiterMaxClients}, string(id[:16]), now) {
			return false
		}
	}
	return l.parAddresses.allowClient(limitRule{limits: []rateLimit{parBytesLimit}, maxKeys: oauthLimiterMaxKeys, cost: size}, "bytes-", ip, now)
}

// oauthLimited is the answer to a request over an OAuth limit.
func oauthLimited(e echo.Context) error {
	e.Response().Header().Set("Retry-After", "60")
	return rateLimitExceeded(e)
}

// parRateLimit limits PARs per client IP, before anything is done for them.
// handleOauthPar has the limits that depend on what is asked.
func (s *Server) parRateLimit(next echo.HandlerFunc) echo.HandlerFunc {
	return func(e echo.Context) error {
		if !s.oauthLimits.allowPar(e.RealIP(), s.limitNow()) {
			return oauthLimited(e)
		}
		return next(e)
	}
}

// limitClientFetches limits the clients' documents that are fetched for a
// client IP. What needs none is not limited at the token endpoint or for
// revocation, as in the reference: an app's server refreshes the sessions of
// all its users from one address.
func (s *Server) limitClientFetches(next echo.HandlerFunc) echo.HandlerFunc {
	return func(e echo.Context) error {
		ip := e.RealIP() // now: a fetch can outlive the request, and e is then another's
		ctx := client.WithFetchLimit(e.Request().Context(), func() bool {
			return s.oauthLimits.allow(clientFetchLimit, "fetch", ip, s.limitNow())
		})
		e.SetRequest(e.Request().WithContext(ctx))
		return next(e)
	}
}
