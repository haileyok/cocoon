package server

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v4"
	"github.com/haileyok/cocoon/internal/sigmemo"
	"github.com/haileyok/cocoon/space"
	atcrypto "github.com/jcalabro/atmos/crypto"
)

// answersWithout compares an answer with the same server's when it remembers no
// signature. It returns the answer.
func answersWithout(t *testing.T, s *Server, call func() xres) xres {
	t.Helper()
	with, sessions, refreshes, credentials, requests := call(), s.sessionSigs, s.refreshSigs, s.credentialSigs, s.requestSigs
	s.sessionSigs, s.refreshSigs, s.credentialSigs, s.requestSigs = nil, nil, nil, nil
	without := call()
	s.sessionSigs, s.refreshSigs, s.credentialSigs, s.requestSigs = sessions, refreshes, credentials, requests
	if with.status != without.status || string(with.raw) != string(without.raw) {
		t.Errorf("%d %s, want %d %s as with no signature remembered", with.status, with.raw, without.status, without.raw)
	}
	return with
}

// What ends a session token's use ends it at once, also when its signature is
// remembered.
func TestRememberedSessionToken(t *testing.T) {
	pds := newSpaceNet(t).newPDS()
	s := pds.s
	var n atomic.Int32
	for name, end := range map[string]func(t *testing.T, a *actor){
		"signed out": func(t *testing.T, a *actor) {
			if err := s.db.Exec(t.Context(), "DELETE FROM sessions WHERE did = ?", nil, a.did).Error; err != nil {
				t.Fatal(err)
			}
		},
		"all sessions ended": func(t *testing.T, a *actor) {
			if err := s.db.Exec(t.Context(), "UPDATE repos SET session_version = session_version + 1 WHERE did = ?", nil, a.did).Error; err != nil {
				t.Fatal(err)
			}
		},
		"taken down": func(t *testing.T, a *actor) {
			mustOK(t, pds.post("com.atproto.admin.updateSubjectStatus", map[string]any{
				"subject":  map[string]any{"$type": "com.atproto.admin.defs#repoRef", "did": a.did},
				"takedown": map[string]any{"applied": true, "ref": "test"},
			}, map[string]string{"Authorization": "Basic " + base64.StdEncoding.EncodeToString([]byte("admin:"+s.config.AdminPassword))}))
		},
		"deleted": func(t *testing.T, a *actor) {
			for _, q := range []string{"DELETE FROM sessions WHERE did = ?", "DELETE FROM repos WHERE did = ?", "DELETE FROM actors WHERE did = ?"} {
				if err := s.db.Exec(t.Context(), q, nil, a.did).Error; err != nil {
					t.Fatal(err)
				}
			}
		},
		"the server has another DID, so the token another audience": func(t *testing.T, a *actor) {
			did := s.config.Did
			t.Cleanup(func() { s.config.Did = did })
			s.config.Did = "did:web:another.test"
		},
		"the server has another key": func(t *testing.T, a *actor) {
			key, kid := s.privateKey, s.publicKid
			t.Cleanup(func() { s.privateKey, s.publicKid = key, kid })
			s.privateKey = modelServerKey()
			_, newKid, err := derivePublicJWK(s.privateKey, "")
			if err != nil || newKid == kid {
				t.Fatal(newKid, err)
			}
			s.publicKid = newKid
		},
	} {
		t.Run(name, func(t *testing.T) {
			a := pds.createActor(fmt.Sprint("user", n.Add(1)))
			call := func() xres { return a.get("com.atproto.server.getSession", nil) }
			mustOK(t, call())
			if !s.sessionSigs.Has(s.sessionSignature(a.access)) {
				t.Fatal("the signature is not remembered")
			}
			mustOK(t, answersWithout(t, s, call))
			end(t, a)
			if got := answersWithout(t, s, call); got.status == 200 {
				t.Errorf("still served: %s", got.raw)
			}
		})
	}

	a := pds.createActor("alice")
	claims, err := s.parseSessionToken(a.access)
	if err != nil {
		t.Fatal(err)
	}
	get := func(token string) func() xres {
		return func() xres {
			return pds.get("com.atproto.server.getSession", nil, map[string]string{"Authorization": "Bearer " + token})
		}
	}
	mustOK(t, get(a.access)())

	t.Run("expired", func(t *testing.T) {
		exp := time.Now().Add(2 * time.Second).Truncate(time.Second)
		token, err := s.signSessionToken(jwt.MapClaims{"scope": claims.Scope, "aud": s.config.Did, "sub": a.did, "iat": time.Now().Unix(), "exp": exp.Unix(), "jti": claims.TokenID, "sid": claims.SessionID})
		if err != nil {
			t.Fatal(err)
		}
		mustOK(t, get(token)())
		if !s.sessionSigs.Has(s.sessionSignature(token)) {
			t.Fatal("the signature is not remembered")
		}
		time.Sleep(time.Until(exp))
		expectErr(t, answersWithout(t, s, get(token)), 400, "ExpiredToken")
	})

	// This server's signature doesn't make a token a session of it.
	t.Run("signed for something else", func(t *testing.T) {
		good := jwt.MapClaims{"scope": claims.Scope, "aud": s.config.Did, "sub": a.did, "iat": time.Now().Unix(), "exp": time.Now().Add(time.Hour).Unix(), "jti": claims.TokenID, "sid": claims.SessionID}
		for name, value := range map[string]any{"aud": "did:web:another.test", "cnf": map[string]any{"jkt": "x"}, "lxm": "x.y.z", "scope": refreshScope} {
			other := maps.Clone(good)
			other[name] = value
			token, err := s.signSessionToken(other)
			if err != nil {
				t.Fatal(err)
			}
			for range 2 {
				if got := answersWithout(t, s, get(token)); got.status == 200 {
					t.Errorf("%s: %s", name, got.raw)
				}
			}
			if s.sessionSigs.Has(s.sessionSignature(token)) {
				t.Errorf("%s: remembered", name)
			}
		}
	})

	t.Run("changed", func(t *testing.T) {
		parts := strings.Split(a.access, ".")
		part := func(i int, from, to string) string {
			b, err := base64.RawURLEncoding.DecodeString(parts[i])
			if err != nil || !strings.Contains(string(b), from) {
				t.Fatalf("part %d is %s: %v", i, b, err)
			}
			changed := append([]string{}, parts...)
			changed[i] = base64.RawURLEncoding.EncodeToString([]byte(strings.Replace(string(b), from, to, 1)))
			return strings.Join(changed, ".")
		}
		b := pds.createActor("bob")
		sig, err := base64.RawURLEncoding.DecodeString(parts[2])
		if err != nil {
			t.Fatal(err)
		}
		sig[10] ^= 1
		for name, token := range map[string]string{
			"another account": part(1, a.did, b.did),
			"no algorithm":    part(0, "ES256", "none"),
			"no signature":    parts[0] + "." + parts[1] + ".",
			"one bit":         parts[0] + "." + parts[1] + "." + base64.RawURLEncoding.EncodeToString(sig),
			"another's":       parts[0] + "." + parts[1] + "." + strings.Split(b.access, ".")[2],
		} {
			for range 2 {
				if got := answersWithout(t, s, get(token)); got.status == 200 {
					t.Errorf("%s: %s", name, got.raw)
				}
			}
			if s.sessionSigs.Has(s.sessionSignature(token)) {
				t.Errorf("%s: remembered", name)
			}
		}
	})
}

// The same for a space credential.
func TestRememberedSpaceCredential(t *testing.T) {
	r := newAuthNet(t)
	for name, end := range map[string]func(t *testing.T, sp string, cred *spaceCredential){
		"revoked": func(t *testing.T, sp string, cred *spaceCredential) {
			mustOK(t, authRevoke(t, r.pds2, r.alice, sp, []string{authJti(t, cred.credential)}, r.bob.did, ""))
		},
		"the repo's account is taken down": func(t *testing.T, sp string, cred *spaceCredential) {
			takedown(t, r.bob, true)
			t.Cleanup(func() { takedown(t, r.bob, false) })
		},
		"the repo's account is deactivated": func(t *testing.T, sp string, cred *spaceCredential) {
			set := func(on bool) {
				if err := r.pds2.s.db.Client().Exec("UPDATE repos SET deactivated = ? WHERE did = ?", on, r.bob.did).Error; err != nil {
					t.Error(err)
				}
			}
			set(true)
			t.Cleanup(func() { set(false) })
		},
		"the issuer has another key": func(t *testing.T, sp string, cred *spaceCredential) {
			key, err := atcrypto.GenerateK256()
			if err != nil {
				t.Fatal(err)
			}
			dir := r.pds1.net.dir
			dir.put(didDocFor(r.alice.did, key, r.pds1.url))
			t.Cleanup(func() { dir.put(didDocFor(r.alice.did, r.alice.key, r.pds1.url)) })
		},
	} {
		t.Run(name, func(t *testing.T) {
			sp := createSpace(t, r.alice, spaceOpts{members: []*actor{r.bob}})
			mustOK(t, doWrite(r.bob, sp, writeOpts{}))
			cred := credentialFor(t, r.bob, r.pds1, sp)
			headers := cred.headers(t, r.bob.did) // signed once, as the reference's client does
			call := func() xres {
				return r.pds2.get("com.atproto.space.listRecords", map[string]string{"space": sp, "repo": r.bob.did}, headers)
			}
			requests := r.pds2.s.requestSigs.Len()
			mustOK(t, call())
			mustOK(t, call())
			if got := r.pds2.s.requestSigs.Len(); got != requests+1 {
				t.Fatalf("%d signatures of requests remembered, want one more than %d", got, requests)
			}
			tok, err := space.ParseSpaceToken(space.TokenCredential, cred.credential)
			if err != nil {
				t.Fatal(err)
			}
			if !r.pds2.s.credentialSigs.Has(tok.Signature(r.alice.key.PublicKey().DIDKey())) {
				t.Fatal("the signature is not remembered")
			}
			mustOK(t, answersWithout(t, r.pds2.s, call))
			end(t, sp, cred)
			if got := answersWithout(t, r.pds2.s, call); got.status == 200 {
				t.Errorf("still served: %s", got.raw)
			}
		})
	}

	// Headers that are sent again are good for what they were signed for, and
	// for nothing else.
	t.Run("the request's headers for something else", func(t *testing.T) {
		sp := createSpace(t, r.alice, spaceOpts{skey: "one", members: []*actor{r.bob}})
		another := createSpace(t, r.alice, spaceOpts{skey: "another", members: []*actor{r.bob}})
		mustOK(t, doWrite(r.bob, sp, writeOpts{}))
		mustOK(t, doWrite(r.bob, another, writeOpts{}))
		cred, other := credentialFor(t, r.bob, r.pds1, sp), credentialFor(t, r.bob, r.pds1, another)
		headers := cred.headers(t, r.bob.did)
		get := func(params, headers map[string]string) xres {
			return answersWithout(t, r.pds2.s, func() xres { return r.pds2.get("com.atproto.space.listRecords", params, headers) })
		}
		params := map[string]string{"space": sp, "repo": r.bob.did}
		mustOK(t, get(params, headers))
		mustOK(t, get(params, headers))
		with := func(name, value string) map[string]string {
			h := maps.Clone(headers)
			h[name] = value
			return h
		}
		for name, res := range map[string]xres{
			"another space":                get(map[string]string{"space": another, "repo": r.bob.did}, headers),
			"another repo":                 get(map[string]string{"space": sp, "repo": r.alice.did}, headers),
			"another credential":           get(map[string]string{"space": another, "repo": r.bob.did}, with("authorization", other.headers(t, r.bob.did)["authorization"])),
			"another audience":             get(params, with("atproto-space-audience", r.alice.did)),
			"a signature for someone else": get(params, with("signature", cred.headers(t, r.alice.did)["signature"])),
			"a signature by another's key": get(params, with("signature", other.headers(t, r.bob.did)["signature"])),
			"no signature":                 get(params, with("signature", "")),
		} {
			if res.status == 200 {
				t.Errorf("%s: served: %s", name, res.raw)
			}
		}
	})

	// A token that is used once has no use for a place in the table.
	t.Run("a delegation token", func(t *testing.T) {
		sp := createSpace(t, r.alice, spaceOpts{members: []*actor{r.bob}})
		token := delegationTokenFor(t, r.bob, sp)
		mustOK(t, exchange(t, r.pds1, sp, token, newP256Key(t), ""))
		tok, err := space.ParseSpaceToken(space.TokenDelegation, token)
		if err != nil {
			t.Fatal(err)
		}
		if r.pds1.s.credentialSigs.Has(tok.Signature(r.bob.key.PublicKey().DIDKey())) {
			t.Error("remembered")
		}
	})
}

// The tokens of a sign-in, a refresh and a sign-up are known when they come back.
func TestIssuedTokensAreRemembered(t *testing.T) {
	known := func(t *testing.T, s *Server, access, refresh string) (a, r bool) {
		t.Helper()
		a, r = s.sessionSigs.Has(s.sessionSignature(access)), s.refreshSigs.Has(s.sessionSignature(refresh))
		if s.sessionSigs.Has(s.sessionSignature(refresh)) || s.refreshSigs.Has(s.sessionSignature(access)) {
			t.Error("a token is in the other kind's table")
		}
		return a, r
	}
	check := func(t *testing.T, s *Server, w *httptest.ResponseRecorder) (access, refresh string) {
		t.Helper()
		var out struct{ AccessJwt, RefreshJwt string }
		if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil || w.Code != 200 {
			t.Fatal(w.Code, w.Body, err)
		}
		if a, r := known(t, s, out.AccessJwt, out.RefreshJwt); !a || !r {
			t.Errorf("knows the access token: %v, and the refresh token: %v", a, r)
		}
		return out.AccessJwt, out.RefreshJwt
	}
	size := func(s *Server) int { return s.sessionSigs.Len() + s.refreshSigs.Len() }
	refresh := func(s *Server, token string) *httptest.ResponseRecorder {
		return serve(s, http.MethodPost, "/xrpc/"+"com.atproto.server.refreshSession", "", map[string]string{"Authorization": "Bearer " + token})
	}

	s := newServerFromArgs(t, "test")
	acct := s.createTestAccount(t, "alice.pds.test")
	_, first := check(t, s, signIn(s, acct, false))
	_, second := check(t, s, refresh(s, first))

	t.Run("not one that differs", func(t *testing.T) {
		parts := strings.Split(second, ".")
		for i := range len(second) {
			if second[i] == '.' {
				continue
			}
			changed := []byte(second)
			for _, bit := range []byte{1, 0x20} { // the second is a letter's case
				changed[i] = second[i] ^ bit
				if s.refreshSigs.Has(s.sessionSignature(string(changed))) || s.sessionSigs.Has(s.sessionSignature(string(changed))) {
					t.Fatalf("knows it with byte %d as %q", i, changed[i])
				}
			}
		}
		_, other := check(t, s, signIn(s, acct, false))
		for name, token := range map[string]string{
			"no signature":       parts[0] + "." + parts[1] + ".",
			"another signature":  parts[0] + "." + parts[1] + "." + strings.Split(other, ".")[2],
			"something after it": second + ".",
		} {
			for range 2 {
				if w := refresh(s, token); w.Code != 400 || !strings.Contains(w.Body.String(), "InvalidToken") {
					t.Errorf("%s: %d %s", name, w.Code, w.Body)
				}
			}
		}
	})

	t.Run("not with another key", func(t *testing.T) {
		key, kid := s.privateKey, s.publicKid
		defer func() { s.privateKey, s.publicKid = key, kid }()
		s.privateKey = modelServerKey()
		var err error
		if _, s.publicKid, err = derivePublicJWK(s.privateKey, ""); err != nil {
			t.Fatal(err)
		}
		if w := refresh(s, second); w.Code != 400 || !strings.Contains(w.Body.String(), "InvalidToken") {
			t.Errorf("%d %s", w.Code, w.Body)
		}
	})

	t.Run("so its signature isn't checked", func(t *testing.T) {
		access, token := check(t, s, signIn(s, acct, false))
		key := s.privateKey
		defer func() { s.privateKey = key }()
		s.privateKey = modelServerKey() // under the same ID, so a check would fail
		if code, body := bearer(s, http.MethodGet, "com.atproto.server.getSession", access); code != 200 {
			t.Error("the access token's was:", code, body)
		}
		if w := refresh(s, token); w.Code != 200 {
			t.Error("the refresh token's was:", w.Code, w.Body)
		}
	})

	// Its kind still counts.
	t.Run("a refresh token is no access token", func(t *testing.T) {
		if code, body := bearer(s, http.MethodGet, "com.atproto.server.getSession", second); code != 400 || body["error"] != "InvalidToken" {
			t.Error(code, body)
		}
	})

	// The client signs in again at ExpiredToken, and only then.
	t.Run("expired", func(t *testing.T) {
		claims := jwt.MapClaims(tokenClaims(t, second))
		claims["exp"] = time.Now().Add(-time.Second).Unix()
		token, err := s.signSessionToken(claims)
		if err != nil {
			t.Fatal(err)
		}
		s.rememberTokens(&Session{RefreshToken: token})
		if w := refresh(s, token); w.Code != 400 || !strings.Contains(w.Body.String(), "ExpiredToken") {
			t.Errorf("%d %s", w.Code, w.Body)
		}
	})

	// Or refresh tokens would push out the access tokens after a restart.
	t.Run("one that was checked is not remembered", func(t *testing.T) {
		_, token := check(t, s, signIn(s, acct, false))
		sessions, refreshes := s.sessionSigs, s.refreshSigs
		defer func() { s.sessionSigs, s.refreshSigs = sessions, refreshes }()
		s.sessionSigs, s.refreshSigs = sigmemo.New(1<<20), sigmemo.New(1<<20)
		check(t, s, refresh(s, token))
		if a, r := known(t, s, token, token); a || r {
			t.Error("remembers it for access:", a, "for refreshing:", r)
		}
	})

	t.Run("not if it isn't stored", func(t *testing.T) {
		allow := failCommits(t, s, "session_refresh_tokens")
		before := size(s)
		if w := signIn(s, acct, false); w.Code != 500 {
			t.Error("a sign-in:", w.Code, w.Body)
		}
		if w := refresh(s, second); w.Code != 500 {
			t.Error("a refresh:", w.Code, w.Body)
		}
		if n := size(s); n != before {
			t.Errorf("remembers %d more tokens", n-before)
		}
		allow()
		check(t, s, refresh(s, second))
	})

	// What ended a session counts for a remembered token as for any other.
	t.Run("after the session's end", func(t *testing.T) {
		for name, end := range map[string]func(token string){
			"signed out": func(token string) {
				if code, body := bearer(s, http.MethodPost, "com.atproto.server.deleteSession", token); code != 200 {
					t.Fatal(code, body)
				}
			},
			"all sessions ended": func(string) {
				mustExec(t, s, "UPDATE repos SET session_version = session_version + 1 WHERE did = ?", acct.Did)
			},
			"used long ago": func(token string) {
				check(t, s, refresh(s, token))
				mustExec(t, s, "UPDATE session_refresh_tokens SET expires_at = ? WHERE id = ?", time.Now().Add(-time.Hour).UTC(), tokenClaims(t, token)["jti"])
			},
		} {
			_, token := check(t, s, signIn(s, acct, false))
			end(token)
			before := size(s)
			with := refresh(s, token)
			sessions, refreshes := s.sessionSigs, s.refreshSigs
			s.sessionSigs, s.refreshSigs = nil, nil
			without := refresh(s, token)
			s.sessionSigs, s.refreshSigs = sessions, refreshes
			if with.Code != 400 || with.Code != without.Code || with.Body.String() != without.Body.String() {
				t.Errorf("%s: %d %s, and %d %s if it isn't remembered", name, with.Code, with.Body, without.Code, without.Body)
			}
			if n := size(s); n != before {
				t.Errorf("%s: remembers %d more tokens", name, n-before)
			}
		}
	})

	t.Run("a taken-down account's", func(t *testing.T) {
		_, token := check(t, s, signIn(s, acct, false))
		setTakedown(t, s, acct.Did, true, "")
		before := size(s)
		if w := refresh(s, token); w.Code == 200 || !strings.Contains(w.Body.String(), "AccountTakedown") {
			t.Errorf("refreshes with a token from before: %d %s", w.Code, w.Body)
		}
		if w := signIn(s, acct, true); w.Code != 200 {
			t.Fatal(w.Code, w.Body)
		}
		if n := size(s); n != before {
			t.Errorf("remembers %d more tokens, but its refresh token isn't stored", n-before)
		}
	})
}

func TestTokensOfSignupAreRemembered(t *testing.T) {
	w := newSignupWorld(t, signupDBs(t, "sqlite")(), "new")
	w.s.sessionSigs, w.s.refreshSigs = sigmemo.New(1<<20), sigmemo.New(1<<20)
	allow := failCommits(t, w.s, "session_refresh_tokens")
	if did, failure := w.signUp(t.Context(), nil); failure == "" {
		t.Fatal("signed up as", did)
	}
	if n := w.s.sessionSigs.Len() + w.s.refreshSigs.Len(); n != 0 {
		t.Errorf("remembers %d tokens of a sign-up that failed", n)
	}
	allow()
	if _, failure := w.signUp(t.Context(), nil); failure != "" {
		t.Fatal(failure)
	}
	if a := w.s.sessionSigs.Len(); a != 1 || !w.s.refreshSigs.Has(w.s.sessionSignature(w.refreshJwt)) {
		t.Errorf("remembers %d access tokens, and the refresh token: %v", a, w.s.refreshSigs.Has(w.s.sessionSignature(w.refreshJwt)))
	}
}

// A remembered signature stands for nothing but itself: what a token says is looked at
// as if it had just been checked. Each of these is remembered by force.
func TestRememberedSessionTokenIsLookedAt(t *testing.T) {
	s := newServerFromArgs(t, "test")
	acct := s.createTestAccount(t, "alice.pds.test")
	sess := mustCreateSession(t, s, acct.Did)
	type changes = map[string]any
	sign := func(token string, header, claims changes) string {
		t.Helper()
		h, c := changes{}, changes(tokenClaims(t, token))
		b, err := jwt.DecodeSegment(strings.Split(token, ".")[0])
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(b, &h); err != nil {
			t.Fatal(err)
		}
		for _, part := range []struct{ of, changes changes }{{h, header}, {c, claims}} {
			for k, v := range part.changes {
				if part.of[k] = v; v == nil {
					delete(part.of, k)
				}
			}
		}
		text, err := (&jwt.Token{Method: jwt.SigningMethodES256, Header: h, Claims: jwt.MapClaims(c)}).SignedString(s.privateKey)
		if err != nil {
			t.Fatal(err)
		}
		return text
	}
	now := time.Now().Unix()
	for _, tc := range []struct {
		name           string
		refresh        bool // refreshes the session, or gets it
		header, claims changes
		want           string // an error, or none
	}{
		{"as it is", false, nil, nil, ""},
		{"as it is, for refreshing", true, nil, nil, ""},
		{"issued in the future: the clock may have been set back", false, nil, changes{"iat": now + 3600}, ""},
		{"expired", false, nil, changes{"exp": now - 1}, "ExpiredToken"},
		{"expired, for refreshing", true, nil, changes{"exp": now - 1}, "ExpiredToken"},
		{"no expiry", false, nil, changes{"exp": nil}, "InvalidToken"},
		{"an expiry in words", false, nil, changes{"exp": "never"}, "InvalidToken"},
		{"for another server", false, nil, changes{"aud": "did:web:another.test"}, "InvalidToken"},
		{"for another server, for refreshing", true, nil, changes{"aud": "did:web:another.test"}, "InvalidToken"},
		{"for nobody", false, nil, changes{"aud": nil}, "InvalidToken"},
		{"for several", false, nil, changes{"aud": []string{s.config.Did, "did:web:another.test"}}, "InvalidToken"},
		{"of nobody", false, nil, changes{"sub": nil}, "InvalidToken"},
		{"of another account", false, nil, changes{"sub": "did:plc:another"}, "InvalidRequest"},
		{"of another session", false, nil, changes{"sid": "another"}, "ExpiredToken"},
		{"of no session", false, nil, changes{"sid": nil}, "InvalidToken"},
		{"with another scope", false, nil, changes{"scope": "com.atproto.another"}, "InvalidToken"},
		{"without a scope", false, nil, changes{"scope": nil}, "InvalidToken"},
		{"for refreshing, used for access", false, nil, changes{"scope": refreshScope, "jti": "x"}, "InvalidToken"},
		{"for access, used for refreshing", true, nil, changes{"scope": accessScope}, "InvalidToken"},
		{"for refreshing, without its ID", true, nil, changes{"jti": nil}, "InvalidToken"},
		{"bound to a key", false, nil, changes{"cnf": changes{"jkt": "x"}}, "InvalidToken"},
		{"for one method", false, nil, changes{"lxm": "com.atproto.server.getSession"}, "InvalidToken"},
		{"a space token", false, changes{"typ": space.TokenSpecs[space.TokenCredential].Typ}, nil, "InvalidToken"},
		{"no algorithm", false, changes{"alg": "none"}, nil, "InvalidToken"},
		{"another algorithm", false, changes{"alg": "HS256"}, nil, "InvalidToken"},
		{"an algorithm that nobody knows", true, changes{"alg": "X"}, nil, "InvalidToken"},
		{"its algorithm not said", true, changes{"alg": nil}, nil, "InvalidToken"},
	} {
		token, set, call := sess.AccessToken, s.sessionSigs, func(token string) (int, map[string]any) {
			return bearer(s, http.MethodGet, "com.atproto.server.getSession", token)
		}
		if tc.refresh {
			token, set, call = sess.RefreshToken, s.refreshSigs, func(token string) (int, map[string]any) {
				code, _, body := refresh(s, token)
				delete(body, "accessJwt")
				delete(body, "refreshJwt")
				return code, body
			}
		}
		token = sign(token, tc.header, tc.claims)
		if set.Has(s.sessionSignature(token)) {
			t.Fatalf("%s: known already", tc.name)
		}
		set.Add(s.sessionSignature(token))
		code, body := call(token)
		if name, _ := body["error"].(string); name != tc.want || (code == 200) != (tc.want == "") {
			t.Errorf("%s: %d %v, want %q", tc.name, code, body, tc.want)
		}
		sessions, refreshes := s.sessionSigs, s.refreshSigs
		s.sessionSigs, s.refreshSigs = nil, nil
		wantCode, want := call(token)
		s.sessionSigs, s.refreshSigs = sessions, refreshes
		if code != wantCode || fmt.Sprint(body) != fmt.Sprint(want) {
			t.Errorf("%s: %d %v, and %d %v if it isn't remembered", tc.name, code, body, wantCode, want)
		}
	}
	if code, body := bearer(s, http.MethodGet, "com.atproto.server.getSession", sess.AccessToken); code != 200 || !s.sessionSigs.Has(s.sessionSignature(sess.AccessToken)) {
		t.Fatalf("%d %v, and it isn't remembered", code, body)
	}
	if code, body := bearer(s, http.MethodGet, "com.atproto.server.getSession", sess.AccessToken+"="); body["error"] != "InvalidToken" {
		t.Errorf("a remembered token with something behind it: %d %v", code, body)
	}
}

// failCommits lets every statement of a transaction that inserts into table succeed,
// but not its COMMIT, until the function that it returns is called.
func failCommits(t *testing.T, s *Server, table string) func() {
	t.Helper()
	for _, q := range []string{
		"PRAGMA foreign_keys = ON", // of the one connection that writes
		"CREATE TABLE no_commit_parent (id INTEGER PRIMARY KEY)",
		"CREATE TABLE no_commit (id INTEGER REFERENCES no_commit_parent(id) DEFERRABLE INITIALLY DEFERRED)",
		"CREATE TRIGGER no_commit_trigger AFTER INSERT ON " + table + " BEGIN INSERT INTO no_commit VALUES (1); END",
	} {
		mustExec(t, s, q)
	}
	return func() { mustExec(t, s, "DROP TRIGGER no_commit_trigger") }
}
