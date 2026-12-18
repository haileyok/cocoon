package main

import (
	"context"
	"fmt"
	"log"
	"maps"
	"math/rand/v2"
	"net/url"
	"sync"
	"time"

	"github.com/haileyok/cocoon/perf/internal/pclient"
	"github.com/haileyok/cocoon/perf/internal/records"
	"github.com/haileyok/cocoon/space"
	atcrypto "github.com/jcalabro/atmos/crypto"
)

type spaceCred struct {
	token string
	key   *atcrypto.P256PrivateKey
	at    time.Time
	// headers are the signed ones by repo, with -sign-once.
	headers map[string]map[string]string
}

type spaceState struct {
	mu    sync.Mutex
	creds map[string]*spaceCred // space|reader DID
	rkeys map[string][]string   // space|repo DID -> rkeys
	kem   map[string]string     // DID -> #atproto_kem did:key
}

func (lg *loadgen) setupSpaces(ctx context.Context) error {
	if len(lg.seed.Spaces) == 0 {
		return fmt.Errorf("seed has no spaces")
	}
	t := time.Now()
	st := &spaceState{creds: map[string]*spaceCred{}, rkeys: map[string][]string{}, kem: map[string]string{}}
	lg.spaceState = st
	type pair struct {
		sp *pclient.Space
		m  string
	}
	var pairs []pair
	for _, sp := range lg.seed.Spaces {
		for _, m := range sp.Members {
			pairs = append(pairs, pair{sp, m})
		}
	}
	plc := pclient.New(lg.cfg.plc, 16)
	err := forEach(ctx, pairs, 16, func(p pair) error {
		a := lg.byDID[p.m]
		if _, err := lg.credential(ctx, p.sp, a, true); err != nil {
			return err
		}
		var lr listRecordsOut
		if _, err := lg.c.Do(ctx, pclient.Req{NSID: "com.atproto.space.listRecords", Token: a.Token, Params: url.Values{
			"space": {p.sp.URI}, "repo": {a.DID}, "collection": {p.sp.Collection}, "limit": {"100"},
		}}, &lr); err != nil {
			return fmt.Errorf("space listRecords %s: %w", a.Handle, err)
		}
		var keys []string
		for _, rec := range lr.Records {
			keys = append(keys, rec.Rkey)
		}
		var data struct {
			VerificationMethods map[string]string `json:"verificationMethods"`
		}
		if err := plc.GetJSON(ctx, "/"+a.DID+"/data", &data); err != nil {
			return fmt.Errorf("plc data %s: %w", a.DID, err)
		}
		st.mu.Lock()
		st.rkeys[p.sp.URI+"|"+a.DID] = keys
		st.kem[a.DID] = data.VerificationMethods["atproto_kem"]
		st.mu.Unlock()
		return nil
	})
	if err != nil {
		return err
	}
	log.Printf("spaces: %d spaces, %d member credentials in %s", len(lg.seed.Spaces), len(pairs), time.Since(t).Round(time.Millisecond))
	return nil
}

// credential returns a credential for reader in sp, refreshing it when it is
// older than 8 minutes (they last 10) or when force is set. Timed calls go
// through lg.timed so the exchange shows up in the results.
func (lg *loadgen) credential(ctx context.Context, sp *pclient.Space, reader *pclient.Account, force bool) (*spaceCred, error) {
	st := lg.spaceState
	k := sp.URI + "|" + reader.DID
	st.mu.Lock()
	c := st.creds[k]
	st.mu.Unlock()
	if c != nil && !force && time.Since(c.at) < 8*time.Minute {
		return c, nil
	}
	var dt struct {
		Token string `json:"token"`
	}
	if err := lg.timed(ctx, "space.getDelegationToken", func() (int64, error) {
		return lg.c.Do(ctx, pclient.Req{NSID: "com.atproto.space.getDelegationToken", Token: reader.Token, Params: url.Values{"space": {sp.URI}}}, &dt)
	}); err != nil {
		return nil, fmt.Errorf("getDelegationToken %s: %w", reader.Handle, err)
	}
	key, err := atcrypto.GenerateP256()
	if err != nil {
		return nil, err
	}
	var ac struct {
		Credential string `json:"credential"`
	}
	if err := lg.timed(ctx, "space.authorizeSpaceSync", func() (int64, error) {
		return lg.c.Do(ctx, pclient.Req{NSID: "com.atproto.space.authorizeSpaceSync", Body: map[string]any{
			"space": sp.URI, "credentialKey": key.PublicKey().DIDKey(), "delegationToken": dt.Token,
		}}, &ac)
	}); err != nil {
		return nil, fmt.Errorf("authorizeSpaceSync %s: %w", reader.Handle, err)
	}
	c = &spaceCred{token: ac.Credential, key: key, at: time.Now(), headers: map[string]map[string]string{}}
	st.mu.Lock()
	st.creds[k] = c
	st.mu.Unlock()
	return c, nil
}

// signedHeaders returns the headers of a request with c to repo. The caller may
// change them.
func (lg *loadgen) signedHeaders(c *spaceCred, repo string) (map[string]string, error) {
	if lg.cfg.signOnce {
		lg.spaceState.mu.Lock()
		h := c.headers[repo]
		lg.spaceState.mu.Unlock()
		if h != nil {
			return maps.Clone(h), nil
		}
	}
	h, err := space.CreateSpaceSigHeaders(c.key, "Atproto-Space-Credential "+c.token, repo)
	if err == nil && lg.cfg.signOnce {
		lg.spaceState.mu.Lock()
		c.headers[repo] = maps.Clone(h)
		lg.spaceState.mu.Unlock()
	}
	return h, err
}

// credGet reads repo in sp as reader, with a space credential. macProfile,
// when set, asks for a MAC as a syncer does.
func (lg *loadgen) credGet(ctx context.Context, r *rand.Rand, name, nsid string, sp *pclient.Space, reader *pclient.Account, repo string, params url.Values, macProfile string) {
	c, err := lg.credential(ctx, sp, reader, false)
	if err != nil {
		return
	}
	h, err := lg.signedHeaders(c, repo)
	if err != nil {
		lg.stats.record(name, 0, 0, err)
		return
	}
	if macProfile != "" {
		lg.spaceState.mu.Lock()
		kem := lg.spaceState.kem[repo]
		lg.spaceState.mu.Unlock()
		enc, err := space.Encapsulate(kem)
		if err != nil {
			lg.stats.record(name, 0, 0, err)
			return
		}
		h["Accept-Signature"] = space.FormatMacRequest(macProfile, enc.KeyShare)
	}
	params.Set("space", sp.URI)
	params.Set("repo", repo)
	lg.timed(ctx, name, func() (int64, error) {
		return lg.c.Do(ctx, pclient.Req{NSID: nsid, Params: params, Headers: h}, nil)
	})
}

func (lg *loadgen) spaceOp(ctx context.Context, r *rand.Rand) { lg.spaceOpN(ctx, r, r.IntN(100)) }

// spaceOpN does the operation that percentile n of the mix picks.
func (lg *loadgen) spaceOpN(ctx context.Context, r *rand.Rand, n int) {
	sp := lg.seed.Spaces[r.IntN(len(lg.seed.Spaces))]
	reader := lg.byDID[sp.Members[r.IntN(len(sp.Members))]]
	target := sp.Members[r.IntN(len(sp.Members))]
	rkey := func(repo string) string {
		lg.spaceState.mu.Lock()
		defer lg.spaceState.mu.Unlock()
		ks := lg.spaceState.rkeys[sp.URI+"|"+repo]
		if len(ks) == 0 {
			return ""
		}
		return ks[r.IntN(len(ks))]
	}
	switch {
	case n < 35:
		lg.timed(ctx, "space.listRecords(self)", func() (int64, error) {
			return lg.c.Do(ctx, pclient.Req{NSID: "com.atproto.space.listRecords", Token: reader.Token, Params: url.Values{
				"space": {sp.URI}, "repo": {reader.DID}, "collection": {sp.Collection}, "limit": {"50"},
			}}, nil)
		})
	case n < 60:
		lg.credGet(ctx, r, "space.listRecords(cred)", "com.atproto.space.listRecords", sp, reader, target,
			url.Values{"collection": {sp.Collection}, "limit": {"50"}}, "")
	case n < 68:
		lg.timed(ctx, "space.getDelegationToken", func() (int64, error) {
			return lg.c.Do(ctx, pclient.Req{NSID: "com.atproto.space.getDelegationToken", Token: reader.Token, Params: url.Values{"space": {sp.URI}}}, nil)
		})
	case n < 75:
		k := rkey(reader.DID)
		if k == "" || r.IntN(3) == 0 {
			k = lg.tids.Next()
		}
		if lg.timed(ctx, "space.putRecord", func() (int64, error) {
			return lg.c.Do(ctx, pclient.Req{NSID: "com.atproto.space.putRecord", Token: reader.Token, Body: map[string]any{
				"space": sp.URI, "repo": reader.DID, "collection": sp.Collection, "rkey": k, "record": records.SpaceRecord(r, sp.Collection),
			}}, nil)
		}) == nil {
			lg.spaceState.mu.Lock()
			key := sp.URI + "|" + reader.DID
			lg.spaceState.rkeys[key] = append(lg.spaceState.rkeys[key], k)
			lg.spaceState.mu.Unlock()
		}
	case n < 79:
		// authorizeSpaceSync (with its getDelegationToken), as a syncer
		// renewing its credential.
		_, _ = lg.credential(ctx, sp, reader, true)
	case n < 88:
		k := rkey(target)
		if k == "" {
			return
		}
		lg.credGet(ctx, r, "space.getRecord(cred+mac)", "com.atproto.space.getRecord", sp, reader, target,
			url.Values{"collection": {sp.Collection}, "rkey": {k}}, space.RecordMacProfile)
	case n < 94:
		lg.credGet(ctx, r, "space.listRepoOps(cred+mac)", "com.atproto.space.listRepoOps", sp, reader, target,
			url.Values{"limit": {"100"}}, space.CommitMacProfile)
	case n < 97:
		lg.credGet(ctx, r, "space.getLatestCommit(cred+mac)", "com.atproto.space.getLatestCommit", sp, reader, target,
			url.Values{}, space.CommitMacProfile)
	default:
		k := rkey(reader.DID)
		if k == "" {
			return
		}
		lg.timed(ctx, "space.getRecord(self)", func() (int64, error) {
			return lg.c.Do(ctx, pclient.Req{NSID: "com.atproto.space.getRecord", Token: reader.Token, Params: url.Values{
				"space": {sp.URI}, "repo": {reader.DID}, "collection": {sp.Collection}, "rkey": {k},
			}}, nil)
		})
	}
}
