package server

import (
	"fmt"
	"maps"
	"testing"
	"time"

	atcrypto "github.com/jcalabro/atmos/crypto"
)

// Methods that take service auth look at a token's form first, then at its
// type, and only then at what it says. The answers here are the reference's
// (xrpc-server/src/auth.ts verifyJwt). A session token sent to one of them is
// the usual mistake, and its type is what tells the client so.
func TestServiceAuthLooksAtTheTypeFirst(t *testing.T) {
	s := newRoutedTestServer(t)
	account := s.createTestAccount(t, "alice.test")
	seedLocalIdentity(t, s, account)
	repo, err := s.getRepoActorByDid(t.Context(), account.Did)
	if err != nil {
		t.Fatal(err)
	}
	session, err := s.createSession(t.Context(), &repo.Repo)
	if err != nil {
		t.Fatal(err)
	}
	key, err := atcrypto.ParsePrivateK256(account.SigningKey)
	if err != nil {
		t.Fatal(err)
	}

	other, err := atcrypto.GenerateK256()
	if err != nil {
		t.Fatal(err)
	}

	type object = map[string]any
	malformed := authAnswer{401, "BadJwt", "poorly formatted jwt"}
	typ := func(typ string) authAnswer {
		return authAnswer{401, "BadJwtType", fmt.Sprintf(`Invalid jwt type "%s"`, typ)}
	}
	// The issuer is looked at before the signature.
	badSignature := func(good authAnswer, message string) authAnswer {
		if good.Error == "UntrustedIss" {
			return good
		}
		return authAnswer{401, "BadJwtSignature", message}
	}
	expired := authAnswer{401, "JwtExpired", "jwt expired"}
	for _, m := range []struct {
		method, nsid string
		// good is the answer to a token with nothing wrong in it: what comes
		// after the checks above.
		good authAnswer
	}{
		{"GET", "com.atproto.admin.getSubjectStatus", authAnswer{401, "UntrustedIss", "Untrusted issuer"}},
		{"POST", "com.atproto.admin.updateSubjectStatus", authAnswer{401, "UntrustedIss", "Untrusted issuer"}},
		{"POST", "com.atproto.server.createAccount", authAnswer{400, "InvalidRequest", "A request body is expected but none was provided"}},
		{"POST", "com.atproto.space.notifyCredentialsRevoked", authAnswer{400, "InvalidRequest", "A request body is expected but none was provided"}},
		{"POST", "com.atproto.space.notifyRepoUpdate", authAnswer{400, "InvalidRequest", "A request body is expected but none was provided"}},
	} {
		sign := func(header, change object) string {
			h := object{"alg": "ES256K", "typ": "JWT"}
			maps.Copy(h, header)
			claims := object{"iss": account.Did, "aud": s.config.Did, "lxm": m.nsid, "exp": time.Now().Add(time.Minute).Unix()}
			maps.Copy(claims, change)
			return signJWTWithHeader(t, key, h, claims)
		}
		mustMatch := ` jwt lexicon method ("lxm"). must match: ` + m.nsid
		for _, tc := range []struct {
			name, token string
			want        authAnswer
		}{
			{"not a token", "garbage", malformed},
			{"an access token", session.AccessToken, typ("at+jwt")},
			{"a refresh token", session.RefreshToken, typ("refresh+jwt")},
			{"an OAuth access token", sign(nil, object{"iss": nil, "lxm": nil, "sub": account.Did, "scope": "atproto", "cnf": object{"jkt": "x"}}), typ("at+jwt")},
			{"an access token without a scope", sign(nil, object{"iss": nil, "lxm": nil, "sub": account.Did}), typ("at+jwt")},
			{"another server's access token", sign(object{"typ": "at+jwt"}, nil), typ("at+jwt")},
			{"a DPoP proof", sign(object{"typ": "dpop+jwt"}, nil), typ("dpop+jwt")},
			{"an expired access token", sign(object{"typ": "at+jwt"}, object{"exp": 1}), typ("at+jwt")},
			{"an access token without an issuer", sign(object{"typ": "at+jwt"}, object{"iss": nil}), typ("at+jwt")},
			{"no algorithm", sign(object{"alg": nil, "typ": "at+jwt"}, nil), malformed},
			{"no issuer", sign(nil, object{"iss": nil}), malformed},
			{"expired", sign(nil, object{"exp": 1, "lxm": "com.example.other"}), expired},
			{"for another method", sign(nil, object{"lxm": "com.example.other"}), authAnswer{401, "BadJwtLexiconMethod", "bad" + mustMatch}},
			{"for no method", sign(nil, object{"lxm": nil}), authAnswer{401, "BadJwtLexiconMethod", "missing" + mustMatch}},
			{"an issuer that is no DID", sign(nil, object{"iss": "alice.test"}), authAnswer{401, "BadJwtIss", "jwt iss is not a valid did"}},
			{"another key", signJWTWithHeader(t, other, object{"alg": "ES256K"}, object{"iss": account.Did, "aud": s.config.Did, "lxm": m.nsid, "exp": time.Now().Add(time.Minute).Unix()}), badSignature(m.good, "jwt signature does not match jwt issuer")},
			{"another kind of key", sign(object{"alg": "ES256"}, nil), badSignature(m.good, "could not verify jwt signature")},
			{"good", sign(nil, nil), m.good},
			{"good, with a subject", sign(nil, object{"sub": account.Did, "scope": "x"}), m.good},
		} {
			if got, _ := askWith(t, s, m.method, "/xrpc/"+m.nsid, "Bearer "+tc.token); got != tc.want {
				t.Errorf("%s, %s:\n got %v\nwant %v", m.nsid, tc.name, got, tc.want)
			}
		}
	}

	// A moderation service's issuer names the service. None is trusted here, so
	// neither that nor its address or signature comes into it.
	for name, token := range map[string]string{
		"a moderation service": signJWT(t, key, "ES256K", object{"iss": "did:web:mod.test#atproto_labeler", "aud": "did:web:other.test", "lxm": "com.atproto.admin.getSubjectStatus", "exp": time.Now().Add(time.Minute).Unix()}, nil),
		"an unknown algorithm": signJWT(t, key, "HS256", object{"iss": account.Did, "aud": s.config.Did, "lxm": "com.atproto.admin.getSubjectStatus", "exp": time.Now().Add(time.Minute).Unix()}, nil),
	} {
		want := authAnswer{401, "UntrustedIss", "Untrusted issuer"}
		if got, _ := askWith(t, s, "GET", "/xrpc/com.atproto.admin.getSubjectStatus", "Bearer "+token); got != want {
			t.Errorf("%s:\n got %v\nwant %v", name, got, want)
		}
	}
}
