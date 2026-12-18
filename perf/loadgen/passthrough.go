package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"math/rand/v2"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/haileyok/cocoon/perf/internal/pclient"
	"github.com/jcalabro/atmos"
)

// The pt: workloads are the load that most of a real PDS's clients make, and
// that the others leave out: requests passed on to an AppView, sign-ins and
// session refreshes, OAuth, blobs, and a firehose with many consumers. They
// run against cocoon and against the reference PDS. See perf/README.md.

var pt struct {
	stub       string
	stubDelay  time.Duration
	limit      int
	behind     int
	blobBytes  int
	blobs      int
	probeRate  float64
	sessions   int
	codes      int
	oneApp     bool
	stalled    int
	prefsBytes int
	stalledAt  int
	active     int
	idleConns  int
	within     time.Duration
	appPws     int
	oneClient  bool
}

func init() {
	flag.StringVar(&pt.stub, "stub", "http://127.0.0.1:2590", "pt: control address of perf/appviewstub")
	flag.DurationVar(&pt.stubDelay, "stub-delay", 0, "pt: how long the AppView takes to answer")
	flag.IntVar(&pt.limit, "limit", 50, "pt:timeline: posts in an answer (50 are 75 KB, or 13 KB gzipped; 1 is 2 KB)")
	flag.IntVar(&pt.behind, "behind", 1, "pt:timeline.merge: posts of every account that the AppView hasn't seen yet")
	flag.IntVar(&pt.blobBytes, "blob-bytes", 500_000, "pt:upload, pt:getblob: size of a blob")
	flag.IntVar(&pt.blobs, "blobs", 64, "pt:getblob: how many different blobs")
	flag.Float64Var(&pt.probeRate, "probe-rate", 0, "pt: also send this many getSession, getRecord, listRecords and getTimeline a second each and, at a tenth of the rate, createRecord and, for pt:login*, some createSession, to see what other clients notice")
	flag.IntVar(&pt.sessions, "sessions", 64, "pt:oauth: OAuth sessions to open (at least -concurrency for pt:oauth.refresh)")
	flag.IntVar(&pt.codes, "codes", 5000, "pt:oauth.code: how many codes to have ready, for the warm-up and the run")
	flag.BoolVar(&pt.oneApp, "one-app", false, "pt:oauth: all sessions are those of one app with a key of its own, and its requests come from one address, as from its server (needs perf/appviewstub). Otherwise they are a public app's, each request from another address, which no real app can do")
	flag.IntVar(&pt.active, "active", 0, "pt: how many accounts, picked at random, the load comes from (0 = all normal ones)")
	flag.IntVar(&pt.idleConns, "idle-conns", 0, "pt: client connections that stay open beside the load, each after one request")
	flag.DurationVar(&pt.within, "within", time.Minute, "pt:comeback: the time in which all clients come back")
	flag.IntVar(&pt.appPws, "app-passwords", 3, "pt:login.app: how many app passwords each account has")
	flag.BoolVar(&pt.oneClient, "one-address", false, "pt:login*: all from the same address (at most 2,000 an hour)")
	flag.IntVar(&pt.prefsBytes, "prefs-bytes", 0, "pt: give each account about this many bytes of preferences first (0: leave them as they are); also what pt:prefs.put writes")
	flag.IntVar(&pt.stalled, "stalled", 0, "pt:fanout, pt:replay: more consumers, that never read")
	flag.IntVar(&pt.stalledAt, "stalled-read", 0, "pt:fanout: bytes a second that a stalled consumer does read")
}

// passthroughWorkload returns a pt: workload, or nil.
func (lg *loadgen) passthroughWorkload(name string) func(context.Context) {
	workers := func(fn opFunc) func(context.Context) {
		return func(ctx context.Context) { lg.withProbe(ctx, func() { lg.runWorkers(ctx, fn) }) }
	}
	switch name {
	case "pt:timeline", "pt:timeline.merge":
		return workers(lg.timelineOp)
	case "pt:app":
		return workers(lg.appOp)
	case "pt:day":
		return workers(lg.dayOp)
	case "pt:unread":
		return workers(func(ctx context.Context, r *rand.Rand) {
			lg.proxied(ctx, lg.anyone(r), "app.bsky.notification.getUnreadCount", nil, nil)
		})
	case "pt:probe": // what the probe sees of an idle server
		return func(ctx context.Context) { lg.withProbe(ctx, func() { <-ctx.Done() }) }
	case "pt:login":
		return workers(lg.loginOp)
	case "pt:login.app":
		return workers(lg.appLoginOp)
	case "pt:login.wrong":
		return workers(lg.wrongLoginOp("server.createSession(wrong)", func(*rand.Rand) string { return "not the password" }))
	case "pt:login.wrongapp": // what could be an app password
		return workers(lg.wrongLoginOp("server.createSession(wrong app)", func(r *rand.Rand) string {
			b := []byte("xxxx-xxxx-xxxx-xxxx")
			for i := range b {
				if b[i] == 'x' {
					b[i] = byte('a' + r.IntN(26))
				}
			}
			return string(b)
		}))
	case "pt:refresh":
		return workers(lg.refreshOp)
	case "pt:signout":
		return lg.runSignOuts
	case "pt:oauth.par":
		return workers(lg.parOp)
	case "pt:oauth.refresh":
		return workers(lg.oauthRefreshOp)
	case "pt:oauth.signin":
		return workers(lg.oauthSignInOp)
	case "pt:oauth.code":
		return workers(lg.oauthCodeOp)
	case "pt:oauth.getSession":
		return workers(lg.oauthGet("com.atproto.server.getSession", ""))
	case "pt:oauth.timeline":
		return workers(lg.oauthGet("app.bsky.feed.getTimeline", fmt.Sprintf("limit=%d", pt.limit)))
	case "pt:prefs.get":
		return workers(func(ctx context.Context, r *rand.Rand) {
			lg.timed(ctx, "actor.getPreferences", func() (int64, error) {
				return lg.c.Do(ctx, pclient.Req{NSID: "app.bsky.actor.getPreferences", Token: lg.anyone(r).Token}, nil)
			})
		})
	case "pt:prefs.put":
		return workers(func(ctx context.Context, r *rand.Rand) {
			a := lg.anyone(r)
			lg.timed(ctx, "actor.putPreferences", func() (int64, error) { return lg.putPreferences(ctx, a, r.IntN(1e6)) })
		})
	case "pt:serviceauth":
		return workers(func(ctx context.Context, r *rand.Rand) {
			lg.timed(ctx, "server.getServiceAuth", func() (int64, error) {
				return lg.c.Do(ctx, pclient.Req{NSID: "com.atproto.server.getServiceAuth", Token: lg.anyone(r).Token,
					Params: url.Values{"aud": {"did:web:video.bsky.app"}, "lxm": {"app.bsky.video.getUploadLimits"}}}, nil)
			})
		})
	case "pt:comeback":
		return func(ctx context.Context) { lg.withProbe(ctx, func() { lg.runComeback(ctx) }) }
	case "pt:upload":
		return workers(lg.uploadOp)
	case "pt:post-image":
		return workers(lg.postImageOp)
	case "pt:getblob":
		return workers(lg.getBlobOp)
	case "pt:fanout":
		return func(ctx context.Context) { lg.runFanout(ctx, false) }
	case "pt:replay":
		return func(ctx context.Context) { lg.runFanout(ctx, true) }
	}
	return nil
}

// passthroughSetup prepares a pt: workload. The accounts have sessions by now.
func (lg *loadgen) passthroughSetup(ctx context.Context, name string) error {
	if err := lg.openIdle(ctx); err != nil {
		return err
	}
	if pt.probeRate > 0 {
		if err := lg.setupReads(ctx); err != nil {
			return err
		}
	}
	if pt.prefsBytes > 0 {
		if err := forEach(ctx, lg.normal, 8, func(a *pclient.Account) error {
			_, err := lg.putPreferences(ctx, a, 0)
			return err
		}); err != nil {
			return err
		}
	}
	switch name {
	case "pt:comeback":
		if err := lg.openSessions(); err != nil {
			return err
		}
		return lg.plainStub(ctx)
	case "pt:timeline", "pt:app", "pt:unread":
		return lg.plainStub(ctx)
	case "pt:day":
		if err := lg.plainStub(ctx); err != nil {
			return err
		}
		if err := lg.setupReads(ctx); err != nil {
			return err
		}
		return lg.openSessions()
	case "pt:timeline.merge":
		return lg.fallBehind(ctx)
	case "pt:login.app":
		if err := lg.plainStub(ctx); err != nil { // for the probe
			return err
		}
		return lg.makeAppPasswords(ctx)
	case "pt:refresh":
		return lg.openSessions()
	case "pt:signout":
		return lg.prepareSignOuts(ctx)
	case "pt:oauth.timeline":
		if err := lg.plainStub(ctx); err != nil {
			return err
		}
		return lg.openOauth(ctx)
	case "pt:oauth.par", "pt:oauth.refresh", "pt:oauth.getSession":
		return lg.openOauth(ctx)
	case "pt:oauth.signin":
		return lg.findIssuer(ctx)
	case "pt:oauth.code":
		return lg.prepareCodes(ctx)
	case "pt:getblob":
		return lg.storeBlobs(ctx)
	}
	if pt.probeRate > 0 { // its timelines
		return lg.plainStub(ctx)
	}
	return nil
}

// putPreferences replaces a's preferences by about -prefs-bytes of them: what
// the app keeps for everybody, saved feeds and labels, and muted words.
func (lg *loadgen) putPreferences(ctx context.Context, a *pclient.Account, n int) (int64, error) {
	type m = map[string]any
	const defs = "app.bsky.actor.defs#"
	prefs := []any{
		m{"$type": defs + "adultContentPref", "enabled": false},
		m{"$type": defs + "personalDetailsPref", "birthDate": "1990-01-01T00:00:00.000Z"},
		m{"$type": defs + "threadViewPref", "sort": "hotness"},
		m{"$type": defs + "feedViewPref", "feed": "home", "hideReplies": n%2 == 0},
		m{"$type": defs + "savedFeedsPrefV2", "items": []any{
			m{"type": "timeline", "value": "following", "pinned": true, "id": "3kzzzzzzzzz2a"},
			m{"type": "feed", "value": "at://did:plc:z72i7hdynmk6r22z27h6tvur/app.bsky.feed.generator/whats-hot", "pinned": true, "id": "3kzzzzzzzzz2b"}}},
	}
	for _, l := range []string{"porn", "sexual", "nudity", "graphic-media"} {
		prefs = append(prefs, m{"$type": defs + "contentLabelPref", "label": l, "visibility": "warn"})
	}
	const word = 100 // bytes of one below, about
	var words []any
	for i := 0; i < (pt.prefsBytes-1100)/word; i++ {
		words = append(words, m{"id": fmt.Sprintf("3k%011d", i), "value": fmt.Sprintf("word %06d", n+i), "targets": []any{"content", "tag"}, "actorTarget": "all"})
	}
	if words != nil {
		prefs = append(prefs, m{"$type": defs + "mutedWordsPref", "items": words})
	}
	return lg.c.Do(ctx, pclient.Req{Method: http.MethodPost, NSID: "app.bsky.actor.putPreferences", Token: a.Token, Body: m{"preferences": prefs}}, nil)
}

func (lg *loadgen) anyone(r *rand.Rand) *pclient.Account { return lg.any.pick(r) }

// withProbe runs fn while other clients read and write now and then.
func (lg *loadgen) withProbe(ctx context.Context, fn func()) {
	if pt.probeRate == 0 {
		fn()
		return
	}
	var wg sync.WaitGroup
	every := func(rate float64, one func(r *rand.Rand)) {
		wg.Go(func() {
			r := rand.New(rand.NewPCG(uint64(rate), uint64(time.Now().UnixNano())))
			for next := time.Now(); ctx.Err() == nil; {
				next = next.Add(time.Duration(r.ExpFloat64() / rate * float64(time.Second)))
				time.Sleep(time.Until(next))
				or := rand.New(rand.NewPCG(r.Uint64(), r.Uint64()))
				wg.Go(func() { one(or) })
			}
		})
	}
	probe := func(name string, req pclient.Req) {
		start := time.Now()
		_, err := lg.probeClient().Do(ctx, req, nil)
		if ctx.Err() != nil {
			return
		}
		if err != nil {
			lg.stats.record("probe."+name, 0, 0, err)
			return
		}
		lg.stats.recordPart("probe."+name, time.Since(start))
	}
	every(pt.probeRate, func(r *rand.Rand) {
		probe("getSession", pclient.Req{NSID: "com.atproto.server.getSession", Token: lg.anyone(r).Token})
	})
	every(pt.probeRate, func(r *rand.Rand) {
		k := lg.pickKnown(r)
		probe("getRecord", pclient.Req{NSID: "com.atproto.repo.getRecord", Params: url.Values{"repo": {k.did}, "collection": {k.collection}, "rkey": {k.rkey}}})
	})
	every(pt.probeRate, func(r *rand.Rand) {
		probe("listRecords", pclient.Req{NSID: "com.atproto.repo.listRecords",
			Params: url.Values{"repo": {lg.anyone(r).DID}, "collection": {"app.bsky.feed.post"}, "limit": {"50"}}})
	})
	every(pt.probeRate, func(r *rand.Rand) {
		probe("getTimeline", pclient.Req{NSID: "app.bsky.feed.getTimeline", Params: url.Values{"limit": {"50"}}, Token: lg.anyone(r).Token})
	})
	every(pt.probeRate/10, func(r *rand.Rand) {
		a := lg.anyone(r)
		probe("createRecord", pclient.Req{NSID: "com.atproto.repo.createRecord", Token: a.Token, Body: post(a.DID, "probe", nil)})
	})
	if strings.HasPrefix(lg.cfg.workload, "pt:login") { // others sign in: each from an address of their own, or all from the same
		signIn := func(name, address string) func(*rand.Rand) {
			return func(r *rand.Rand) {
				req := login(lg.anyone(r), "")
				req.Headers = map[string]string{"X-Forwarded-For": address}
				if address == "" {
					req.Headers["X-Forwarded-For"] = pclient.AnyIP()
				}
				probe(name, req)
			}
		}
		every(pt.probeRate/20, signIn("createSession", ""))
		every(pt.probeRate/50, signIn("createSession(shared address)", "203.0.113.7"))
	}
	fn()
	wg.Wait()
}

var probeClient atomic.Pointer[pclient.Client]

// probeClient has connections of its own, so that it doesn't wait for a free
// one behind the load.
func (lg *loadgen) probeClient() *pclient.Client {
	if c := probeClient.Load(); c != nil {
		return c
	}
	probeClient.CompareAndSwap(nil, pclient.New(lg.cfg.pds, 64))
	return probeClient.Load()
}

func post(did, text string, embed any) map[string]any {
	record := map[string]any{"$type": "app.bsky.feed.post", "text": text, "createdAt": time.Now().UTC().Format("2006-01-02T15:04:05.000Z")}
	if embed != nil {
		record["embed"] = embed
	}
	return map[string]any{"repo": did, "collection": "app.bsky.feed.post", "record": record}
}

// --- requests passed on ---

func setStub(ctx context.Context, q url.Values) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, pt.stub+"/set?"+q.Encode(), nil)
	if err != nil {
		return err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return fmt.Errorf("the AppView stub: %w", err)
	}
	return resp.Body.Close()
}

// plainStub has the AppView say that it has seen everything, as it nearly
// always does, so that nothing is merged.
func (lg *loadgen) plainStub(ctx context.Context) error {
	return setStub(ctx, url.Values{"rev": {"7zzzzzzzzzzzz"}, "delay": {pt.stubDelay.String()}})
}

// fallBehind makes posts that the AppView says it hasn't seen.
func (lg *loadgen) fallBehind(ctx context.Context) error {
	rev := atmos.NewTID(time.Now().UnixMicro(), 0).String()
	time.Sleep(10 * time.Millisecond)
	if err := setStub(ctx, url.Values{"rev": {rev}, "delay": {pt.stubDelay.String()}}); err != nil {
		return err
	}
	return forEach(ctx, lg.normal, 8, func(a *pclient.Account) error {
		for i := range pt.behind {
			if _, err := lg.c.Do(ctx, pclient.Req{NSID: "com.atproto.repo.createRecord", Token: a.Token, Body: post(a.DID, fmt.Sprint("just now ", i), nil)}, nil); err != nil {
				return err
			}
		}
		return nil
	})
}

func (lg *loadgen) proxied(ctx context.Context, a *pclient.Account, method string, params url.Values, headers map[string]string) {
	lg.timed(ctx, strings.TrimPrefix(method, "app.bsky."), func() (int64, error) {
		h := map[string]string{"atproto-accept-labelers": "did:plc:ar7c4by46qjdydhdevvrndac;redact", "accept-language": "en"}
		for k, v := range headers {
			h[k] = v
		}
		if lg.cfg.gzip {
			h["accept-encoding"] = "gzip"
		}
		return lg.c.Do(ctx, pclient.Req{NSID: method, Params: params, Token: a.Token, Headers: h}, nil)
	})
}

func (lg *loadgen) timelineOp(ctx context.Context, r *rand.Rand) {
	lg.proxied(ctx, lg.anyone(r), "app.bsky.feed.getTimeline", url.Values{"limit": {fmt.Sprint(pt.limit)}}, nil)
}

// appOp is a guess at what an open Bluesky app asks for, by how often.
func (lg *loadgen) appOp(ctx context.Context, r *rand.Rand) {
	a := lg.anyone(r)
	chat := map[string]string{"atproto-proxy": "did:web:appview.zz#bsky_chat"}
	appView := map[string]string{"atproto-proxy": "did:web:appview.zz#bsky_appview"}
	switch n := r.IntN(100); {
	case n < 25:
		lg.proxied(ctx, a, "app.bsky.notification.getUnreadCount", nil, appView)
	case n < 45:
		lg.proxied(ctx, a, "chat.bsky.convo.getLog", url.Values{"cursor": {"2222222222222"}}, chat)
	case n < 60:
		lg.proxied(ctx, a, "app.bsky.feed.getTimeline", url.Values{"limit": {"1"}}, appView)
	case n < 75:
		lg.proxied(ctx, a, "app.bsky.feed.getTimeline", url.Values{"limit": {"50"}}, appView)
	case n < 83:
		lg.proxied(ctx, a, "app.bsky.feed.getFeed", url.Values{"limit": {"30"}, "feed": {"at://did:web:feedgen.zz/app.bsky.feed.generator/whats-hot"}}, appView)
	case n < 90:
		lg.proxied(ctx, a, "app.bsky.actor.getProfile", url.Values{"actor": {lg.anyone(r).DID}}, appView)
	case n < 95:
		lg.proxied(ctx, a, "app.bsky.notification.listNotifications", url.Values{"limit": {"40"}}, appView)
	default:
		lg.proxied(ctx, a, "chat.bsky.convo.listConvos", url.Values{"limit": {"20"}}, chat)
	}
}

// dayOp is a guess at what people's accounts bring to a server on a day without
// imports or many exports: their open apps, the AppView and relays that read, and
// what they write. No measurement of a real server is behind the shares.
func (lg *loadgen) dayOp(ctx context.Context, r *rand.Rand) {
	a := lg.anyone(r)
	switch n := r.IntN(100); {
	case n < 45:
		lg.appOp(ctx, r)
	case n < 57:
		lg.createRecord(ctx, r, a)
	case n < 67:
		k := lg.pickKnown(r)
		lg.get(ctx, "repo.getRecord", "com.atproto.repo.getRecord", url.Values{"repo": {k.did}, "collection": {k.collection}, "rkey": {k.rkey}})
	case n < 72:
		lg.get(ctx, "repo.listRecords", "com.atproto.repo.listRecords", url.Values{"repo": {a.DID}, "collection": {"app.bsky.feed.post"}, "limit": {"50"}})
	case n < 78:
		lg.timed(ctx, "server.getSession", func() (int64, error) {
			return lg.c.Do(ctx, pclient.Req{NSID: "com.atproto.server.getSession", Token: a.Token}, nil)
		})
	case n < 81:
		lg.refreshOp(ctx, r)
	case n < 86:
		lg.timed(ctx, "actor.getPreferences", func() (int64, error) {
			return lg.c.Do(ctx, pclient.Req{NSID: "app.bsky.actor.getPreferences", Token: a.Token}, nil)
		})
	case n < 94:
		for len(lg.seed.Blobs[a.DID]) == 0 {
			a = lg.anyone(r)
		}
		bs := lg.seed.Blobs[a.DID]
		lg.get(ctx, "sync.getBlob", "com.atproto.sync.getBlob", url.Values{"did": {a.DID}, "cid": {bs[r.IntN(len(bs))]}})
	case n < 96:
		body, mime := blobBody(r, 100_000)
		lg.timed(ctx, "repo.uploadBlob", func() (int64, error) {
			_, err := lg.upload(ctx, a, body, mime)
			return int64(len(body)), err
		})
	case n < 99:
		lg.get(ctx, "sync.getLatestCommit", "com.atproto.sync.getLatestCommit", url.Values{"did": {a.DID}})
	default:
		lg.getRepo(ctx, a)
	}
}

// --- password sessions ---

func (lg *loadgen) loginOp(ctx context.Context, r *rand.Rand) {
	a := lg.anyone(r)
	lg.timed(ctx, "server.createSession", func() (int64, error) { return lg.c.Do(ctx, login(a, ""), nil) })
}

// login signs in with the account's own password, or another if given.
func login(a *pclient.Account, password string) pclient.Req {
	if password == "" {
		password = a.Password
	}
	req := pclient.Req{NSID: "com.atproto.server.createSession", Body: map[string]string{"identifier": a.DID, "password": password}}
	if pt.oneClient {
		req.Headers = map[string]string{"X-Forwarded-For": "198.51.100.7"}
	}
	return req
}

// wrongLoginOp counts as a success if the server refuses the password.
func (lg *loadgen) wrongLoginOp(name string, password func(*rand.Rand) string) opFunc {
	return func(ctx context.Context, r *rand.Rand) {
		a := lg.anyone(r)
		lg.timed(ctx, name, func() (int64, error) {
			n, err := lg.c.Do(ctx, login(a, password(r)), nil)
			if err == nil {
				return n, errors.New("a wrong password was accepted")
			}
			if refused := (*pclient.Error)(nil); errors.As(err, &refused) && refused.Status == http.StatusUnauthorized {
				return n, nil
			}
			return n, err
		})
	}
}

// appPasswords are by DID.
var appPasswords = map[string][]string{}

func (lg *loadgen) makeAppPasswords(ctx context.Context) error {
	start := time.Now()
	var mu sync.Mutex
	err := forEach(ctx, lg.normal, 16, func(a *pclient.Account) error {
		for i := range pt.appPws {
			var out struct{ Password string }
			if _, err := lg.c.Do(ctx, pclient.Req{NSID: "com.atproto.server.createAppPassword", Token: a.Token, Body: map[string]string{"name": fmt.Sprint("bot ", i)}}, &out); err != nil {
				return err
			}
			mu.Lock()
			appPasswords[a.DID] = append(appPasswords[a.DID], out.Password)
			mu.Unlock()
		}
		return nil
	})
	log.Printf("made %d app passwords for each of %d accounts in %s", pt.appPws, len(lg.normal), time.Since(start).Round(time.Millisecond))
	return err
}

// appLoginOp signs in as bots do, with an app password.
func (lg *loadgen) appLoginOp(ctx context.Context, r *rand.Rand) {
	a := lg.anyone(r)
	pws := appPasswords[a.DID]
	lg.timed(ctx, "server.createSession(app)", func() (int64, error) {
		return lg.c.Do(ctx, login(a, pws[r.IntN(len(pws))]), nil)
	})
}

var refreshTokens chan string

func (lg *loadgen) openSessions() error {
	refreshTokens = make(chan string, len(lg.normal))
	if k, err := lg.readKept(); err != nil {
		return err
	} else if len(k.Refresh) > 0 {
		for _, t := range k.Refresh[:min(len(k.Refresh), len(lg.normal))] {
			refreshTokens <- t
		}
		return nil
	}
	for _, a := range lg.normal {
		if a.Refresh == "" {
			return errors.New("the seed file has access tokens but no refresh tokens")
		}
		refreshTokens <- a.Refresh
	}
	return nil
}

// refreshOp exchanges a refresh token. Nobody else uses it meanwhile, because
// it is good for one exchange.
func (lg *loadgen) refreshOp(ctx context.Context, _ *rand.Rand) {
	var token string
	select {
	case token = <-refreshTokens:
	case <-ctx.Done():
		return
	}
	var out struct{ RefreshJwt string }
	if lg.whole(ctx, "server.refreshSession", func(ctx context.Context) error {
		_, err := lg.c.Do(ctx, pclient.Req{Method: http.MethodPost, NSID: "com.atproto.server.refreshSession", Token: token}, &out)
		return err
	}) == nil {
		token = out.RefreshJwt
	}
	refreshTokens <- token
}

// --- blobs ---

// A blob of more than maxImage bytes is a video.
const maxImage = 900_000

// blobBody is n bytes that no one has uploaded before, beginning as a JPEG or
// an MP4 does.
func blobBody(r *rand.Rand, n int) (body []byte, mime string) {
	n = max(n, 64)
	body, mime = make([]byte, n), "image/jpeg"
	start := "\xff\xd8\xff\xe0\x00\x10JFIF\x00\x01"
	if n > maxImage {
		start, mime = "\x00\x00\x00\x18ftypmp42", "video/mp4"
	}
	// Random bytes cost more to make than to send, so a few repeat.
	for i := copy(body, start); i < 4096 && i < n; i++ {
		body[i] = byte(r.Uint32())
	}
	for i := 4096; i < n; i *= 2 {
		copy(body[i:], body[:i])
	}
	return body, mime
}

type blobRef struct {
	Type string `json:"$type"`
	Ref  struct {
		Link string `json:"$link"`
	} `json:"ref"`
	MimeType string `json:"mimeType"`
	Size     int    `json:"size"`
}

func (lg *loadgen) upload(ctx context.Context, a *pclient.Account, body []byte, mime string) (*blobRef, error) {
	var out struct {
		Blob blobRef `json:"blob"`
	}
	_, err := lg.c.Do(ctx, pclient.Req{NSID: "com.atproto.repo.uploadBlob", Token: a.Token, RawBody: body, ContentType: mime}, &out)
	return &out.Blob, err
}

func (lg *loadgen) uploadOp(ctx context.Context, r *rand.Rand) {
	a := lg.anyone(r)
	body, mime := blobBody(r, pt.blobBytes)
	lg.timed(ctx, "repo.uploadBlob", func() (int64, error) {
		_, err := lg.upload(ctx, a, body, mime)
		return int64(len(body)), err
	})
}

func withBlob(b *blobRef) any {
	if b.MimeType == "video/mp4" {
		return map[string]any{"$type": "app.bsky.embed.video", "video": b}
	}
	return map[string]any{"$type": "app.bsky.embed.images", "images": []any{map[string]any{"alt": "", "image": b}}}
}

// postImageOp uploads an image and makes the post that shows it. Only then do
// both servers have the file where it stays.
func (lg *loadgen) postImageOp(ctx context.Context, r *rand.Rand) {
	a := lg.anyone(r)
	body, mime := blobBody(r, pt.blobBytes)
	var blob *blobRef
	if lg.timed(ctx, "repo.uploadBlob", func() (n int64, err error) {
		blob, err = lg.upload(ctx, a, body, mime)
		return int64(len(body)), err
	}) != nil {
		return
	}
	start := time.Now()
	_, err := lg.c.Do(ctx, pclient.Req{NSID: "com.atproto.repo.createRecord", Token: a.Token, Body: post(a.DID, "look", withBlob(blob))}, nil)
	if err == nil {
		lg.stats.recordPart("repo.createRecord", time.Since(start))
	} else if ctx.Err() == nil {
		lg.stats.record("repo.createRecord", 0, 0, err)
	}
}

type storedBlob struct{ did, cid string }

var storedBlobs []storedBlob

func (lg *loadgen) storeBlobs(ctx context.Context) error {
	start := time.Now()
	stored := make([]storedBlob, pt.blobs)
	next := make([]int, pt.blobs)
	for i := range next {
		next[i] = i
	}
	err := forEach(ctx, next, 4, func(i int) error {
		r := rand.New(rand.NewPCG(uint64(i), uint64(start.UnixNano())))
		a := lg.normal[i%len(lg.normal)]
		body, mime := blobBody(r, pt.blobBytes)
		blob, err := lg.upload(ctx, a, body, mime)
		if err != nil {
			return err
		}
		stored[i] = storedBlob{a.DID, blob.Ref.Link}
		_, err = lg.c.Do(ctx, pclient.Req{NSID: "com.atproto.repo.createRecord", Token: a.Token, Body: post(a.DID, "look", withBlob(blob))}, nil)
		return err
	})
	storedBlobs = stored
	log.Printf("stored %d blobs of %d bytes in %s", pt.blobs, pt.blobBytes, time.Since(start).Round(time.Millisecond))
	return err
}

func (lg *loadgen) getBlobOp(ctx context.Context, r *rand.Rand) {
	b := storedBlobs[r.IntN(len(storedBlobs))]
	lg.timed(ctx, "sync.getBlob", func() (int64, error) {
		n, err := lg.c.Do(ctx, pclient.Req{NSID: "com.atproto.sync.getBlob", Params: url.Values{"did": {b.did}, "cid": {b.cid}}}, nil)
		if err == nil && int(n) != pt.blobBytes {
			err = fmt.Errorf("got %d bytes", n)
		}
		return n, err
	})
}

func decodeBody(resp *http.Response, out any) error {
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}
	if resp.StatusCode/100 != 2 {
		return &pclient.Error{Status: resp.StatusCode, Body: string(b)}
	}
	if out == nil {
		return nil
	}
	return json.Unmarshal(b, out)
}
