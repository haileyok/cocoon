package server

import (
	"encoding/base64"
	"strings"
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
	with, memory := call(), s.signatures
	s.signatures = nil
	without := call()
	s.signatures = memory
	if with.status != without.status || string(with.raw) != string(without.raw) {
		t.Errorf("%d %s, want %d %s as with no signature remembered", with.status, with.raw, without.status, without.raw)
	}
	return with
}

// remembered counts the signatures that s remembers.
func remembered(s *Server, keys ...sigmemo.Key) (n int) {
	for _, k := range keys {
		if s.signatures.Has(k) {
			n++
		}
	}
	return n
}

// What ends a session token's use ends it at once, also when its signature is
// remembered.
func TestRememberedSessionToken(t *testing.T) {
	pds := newSpaceNet(t).newPDS()
	s := pds.s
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
			a := pds.createActor("a" + strings.ReplaceAll(name[len(name)-5:], " ", ""))
			call := func() xres { return a.get("com.atproto.server.getSession", nil) }
			mustOK(t, call())
			if remembered(s, s.sessionSignature(a.access)) != 1 {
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
		if remembered(s, s.sessionSignature(token)) != 1 {
			t.Fatal("the signature is not remembered")
		}
		time.Sleep(time.Until(exp))
		expectErr(t, answersWithout(t, s, get(token)), 400, "ExpiredToken")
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
			if remembered(s, s.sessionSignature(token)) != 0 {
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
			call := func() xres {
				return cred.get(t, r.pds2, "com.atproto.space.listRecords", map[string]string{"space": sp, "repo": r.bob.did})
			}
			mustOK(t, call())
			tok, err := space.ParseSpaceToken(space.TokenCredential, cred.credential)
			if err != nil {
				t.Fatal(err)
			}
			if remembered(r.pds2.s, tok.Signature(r.alice.key.PublicKey().DIDKey())) != 1 {
				t.Fatal("the signature is not remembered")
			}
			mustOK(t, answersWithout(t, r.pds2.s, call))
			end(t, sp, cred)
			if got := answersWithout(t, r.pds2.s, call); got.status == 200 {
				t.Errorf("still served: %s", got.raw)
			}
		})
	}
}
