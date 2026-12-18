package server

import (
	"encoding/base64"
	"fmt"
	"maps"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v4"
	"github.com/haileyok/cocoon/space"
	atcrypto "github.com/jcalabro/atmos/crypto"
)

// answersWithout compares an answer with the same server's when it remembers no
// signature. It returns the answer.
func answersWithout(t *testing.T, s *Server, call func() xres) xres {
	t.Helper()
	with, sessions, credentials, requests := call(), s.sessionSigs, s.credentialSigs, s.requestSigs
	s.sessionSigs, s.credentialSigs, s.requestSigs = nil, nil, nil
	without := call()
	s.sessionSigs, s.credentialSigs, s.requestSigs = sessions, credentials, requests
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
