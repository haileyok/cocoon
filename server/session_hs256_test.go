package server

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"log"
	"log/slog"
	"maps"
	"math/rand/v2"
	"net/http"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v4"
	"github.com/haileyok/cocoon/internal/helpers"
	"github.com/haileyok/cocoon/models"
)

// realTokens is testdata/session_tokens.json: what servers gave out that ran, of a version
// before HS256 (bfd3e85), with HS256, and the reference PDS (atproto 941254a). Both of the
// first had the key jwk, which is good for nothing else. For each way to sign in there is an
// access token and a refresh token.
type realTokens struct {
	Server, Account, Secret string
	Tokens                  map[string][]string
}

func readRealTokens(t *testing.T) (key *ecdsa.PrivateKey, before, hs256, reference realTokens) {
	t.Helper()
	b, err := os.ReadFile("testdata/session_tokens.json")
	if err != nil {
		t.Fatal(err)
	}
	var all struct {
		JWK       json.RawMessage
		Before    realTokens `json:"cocoon bfd3e85"`
		HS256     realTokens `json:"cocoon with HS256"`
		Reference realTokens
	}
	if err := json.Unmarshal(b, &all); err != nil {
		t.Fatal(err)
	}
	k, err := helpers.ParseJWKFromBytes(all.JWK)
	if err != nil {
		t.Fatal(err)
	}
	key = new(ecdsa.PrivateKey)
	if err := k.Raw(key); err != nil {
		t.Fatal(err)
	}
	return key, all.Before, all.HS256, all.Reference
}

// useKey gives s another signing key.
func useKey(t *testing.T, s *Server, key *ecdsa.PrivateKey) {
	t.Helper()
	mac, err := newSessionMAC(key)
	if err != nil {
		t.Fatal(err)
	}
	_, kid, err := derivePublicJWK(key, "")
	if err != nil {
		t.Fatal(err)
	}
	s.privateKey, s.publicKid, s.sessionMAC = key, kid, mac
}

// tokenParts returns what the header and the claims of a token say, as text.
func tokenParts(t *testing.T, token string) (header, claims string) {
	t.Helper()
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		t.Fatalf("no JWT: %s", token)
	}
	h, err1 := base64.RawURLEncoding.DecodeString(parts[0])
	c, err2 := base64.RawURLEncoding.DecodeString(parts[1])
	if err1 != nil || err2 != nil {
		t.Fatal(err1, err2)
	}
	return string(h), string(c)
}

func tokenAlg(t *testing.T, token string) string {
	t.Helper()
	header, _ := tokenParts(t, token)
	var h struct{ Alg string }
	if err := json.Unmarshal([]byte(header), &h); err != nil {
		t.Fatal(err)
	}
	return h.Alg
}

// Tokens are the reference's to the byte, but that they name their session at the end. Its
// clients can read the same from them, and in the same order.
func TestSessionTokensAsTheReferences(t *testing.T) {
	s := newTestServer(t)
	s.config.SessionHS256 = true
	_, _, _, reference := readRealTokens(t)
	s.config.Did = reference.Server
	for way, tokens := range reference.Tokens {
		access, refresh := tokenClaims(t, tokens[0]), tokenClaims(t, tokens[1])
		if access["iat"] != refresh["iat"] {
			t.Fatalf("%s: the tokens aren't of one sign-in: %v and %v", way, access, refresh)
		}
		now := time.Unix(int64(access["iat"].(float64)), 999)
		got, err := s.signSessionTokens(&models.Session{ID: "x", Did: reference.Account, Scope: access["scope"].(string)}, refresh["jti"].(string), now)
		if err != nil {
			t.Fatal(err)
		}
		for i, token := range []string{got.AccessToken, got.RefreshToken} {
			header, claims := tokenParts(t, token)
			wantHeader, wantClaims := tokenParts(t, tokens[i])
			if header != wantHeader || claims != strings.TrimSuffix(wantClaims, "}")+`,"sid":"x"}` {
				t.Errorf("%s: token %d is\n%s %s, and the reference's\n%s %s", way, i, header, claims, wantHeader, wantClaims)
			}
		}
	}
	if len(reference.Tokens) != 6 {
		t.Errorf("compared %d ways to sign in", len(reference.Tokens))
	}
}

// Every version accepts the tokens of the ones before, and of those after it that only
// differ in what they sign with. Without this the people who have them are signed out.
func TestSessionTokensOfOtherVersions(t *testing.T) {
	key, before, hs256, reference := readRealTokens(t)
	for _, setting := range []bool{false, true} {
		s := newTestServer(t)
		s.config.SessionHS256, s.config.Did = setting, before.Server
		useKey(t, s, key)
		s.publicKid = "of the file" // no signature depends on it
		for alg, from := range map[string]realTokens{"ES256": before, "HS256": hs256} {
			if len(from.Tokens) != 6 {
				t.Errorf("%s: %d ways to sign in", alg, len(from.Tokens))
			}
			for way, tokens := range from.Tokens {
				for i, token := range tokens {
					if got := tokenAlg(t, token); got != alg {
						t.Fatalf("%s: signed with %s, want %s", way, got, alg)
					}
					says := tokenClaims(t, token)
					for range 2 { // when it is remembered, too
						got, err := s.parseSessionToken(token)
						if err != nil {
							t.Fatalf("%s, %s, token %d: %v", alg, way, i, err)
						}
						if got.Did != from.Account || got.Scope != says["scope"] || got.SessionID != says["sid"] || got.legacy ||
							got.isRefresh() != (i == 1) || got.isRefresh() && got.TokenID != says["jti"] || got.ExpiresAt.Unix() != int64(says["exp"].(float64)) {
							t.Errorf("%s, %s, token %d says %v, and is read as %+v", alg, way, i, says, got)
						}
					}
				}
			}
		}

		// Whoever has another key, or is another server, takes neither.
		all := slices.Concat(slices.Collect(maps.Values(before.Tokens)), slices.Collect(maps.Values(hs256.Tokens)))
		refused := func(what string, all [][]string) {
			for _, token := range slices.Concat(all...) {
				if c, err := s.parseSessionToken(token); err == nil {
					t.Errorf("%s: %s is accepted as %+v", what, token, c)
				}
			}
		}
		s.config.Did = "did:web:another.test"
		refused("another server's", all)
		s.config.Did = reference.Server
		refused("the reference's", slices.Collect(maps.Values(reference.Tokens)))
		s.config.Did = before.Server
		useKey(t, s, newTestServer(t).privateKey)
		refused("signed with another key", all)
	}
}

// The setting can be turned on and off while people are signed in. A refresh gives the kind
// that it says, whichever kind it was asked with.
func TestSessionHS256TurnedOnAndOff(t *testing.T) {
	eachSessionDB(t, func(t *testing.T, s *Server, acct *testAccount) {
		var sessions []*Session
		exchanged := map[string]int{}
		live := func(when string) {
			t.Helper()
			for i, sess := range sessions {
				if code, body := getSession(s, sess.AccessToken); code != 200 || body["did"] != acct.Did {
					t.Errorf("%s, session %d, signed with %s: %d %v", when, i, tokenAlg(t, sess.AccessToken), code, body)
				}
			}
		}
		for round, on := range []bool{false, true, false, true, true, false} {
			s.config.SessionHS256 = on
			alg, when := map[bool]string{false: "ES256", true: "HS256"}[on], fmt.Sprintf("round %d", round)
			live(when) // those of the rounds before
			sessions = append(sessions, mustCreateSession(t, s, acct.Did), mustCreateSession(t, s, acct.Did))
			live(when)
			for i, sess := range sessions {
				if i%3 == round%3 {
					continue // some stay as they are
				}
				var id any
				for range 2 { // it can be used again, and gives the same one
					code, next, body := refresh(s, sess.RefreshToken)
					if code != 200 {
						t.Fatalf("%s, session %d, a refresh with %s: %d %v", when, i, tokenAlg(t, sess.RefreshToken), code, body)
					}
					if a, r := tokenAlg(t, next.AccessToken), tokenAlg(t, next.RefreshToken); a != alg || r != alg {
						t.Errorf("%s, session %d: new tokens signed with %s and %s, want %s", when, i, a, r, alg)
					}
					jti := tokenClaims(t, next.RefreshToken)["jti"]
					if id != nil && jti != id {
						t.Errorf("%s, session %d: used again it gives %v, and gave %v", when, i, jti, id)
					}
					exchanged[tokenAlg(t, sess.RefreshToken)+" for "+alg]++
					id, sessions[i] = jti, next
				}
			}
			live(when)
		}
		// Among them, with the setting off again, tokens from the time when it was on.
		for _, pair := range []string{"ES256 for ES256", "ES256 for HS256", "HS256 for HS256", "HS256 for ES256"} {
			if exchanged[pair] == 0 {
				t.Errorf("no refresh exchanged %s: %v", pair, exchanged)
			}
		}
		kinds := map[string]int{}
		for i, sess := range sessions {
			kinds[tokenAlg(t, sess.RefreshToken)]++
			if code, body := bearer(s, http.MethodPost, "com.atproto.server.deleteSession", sess.RefreshToken); code != 200 {
				t.Errorf("session %d can't sign out: %d %v", i, code, body)
			}
			if code, body := getSession(s, sess.AccessToken); code != 400 || body["error"] != "ExpiredToken" {
				t.Errorf("session %d after it signed out: %d %v", i, code, body)
			}
			if code, _, body := refresh(s, sess.RefreshToken); code != 400 || body["error"] != "ExpiredToken" {
				t.Errorf("session %d refreshes after it signed out: %d %v", i, code, body)
			}
		}
		if len(kinds) != 2 {
			t.Errorf("all sessions had tokens of one kind in the end: %v", kinds)
		}
	})
}

// The setting reaches what signs, and the default is ES256.
func TestSessionHS256Setting(t *testing.T) {
	for want, change := range map[string]func(*Args){"ES256": func(*Args) {}, "HS256": func(a *Args) { a.SessionHS256 = true }} {
		s := newServerFromArgsWithLogger(t, "test", discardLogger(), change)
		var out struct{ AccessJwt, RefreshJwt string }
		w := signIn(s, s.createTestAccount(t, "alice.pds.test"), false)
		if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil || w.Code != 200 {
			t.Fatal(w.Code, w.Body, err)
		}
		if a, r := tokenAlg(t, out.AccessJwt), tokenAlg(t, out.RefreshJwt); a != want || r != want {
			t.Errorf("signs with %s and %s, want %s", a, r, want)
		}
		// Those with HS256 have no use for a place in memory.
		if n := s.sessionSigs.Len() + s.refreshSigs.Len(); n != map[string]int{"ES256": 2, "HS256": 0}[want] {
			t.Errorf("%s: %d tokens are remembered", want, n)
		}
	}
}

// Nobody can make a session token without this server's private key, or change one: not by
// mixing up the two kinds, and not with anything that is public or that somebody chose.
func TestForgedSessionTokens(t *testing.T) {
	const sessionSecret = "browser-cookie-test-signing-key-32"
	s := newServerFromArgsWithLogger(t, "test", discardLogger(), func(a *Args) { a.SessionSecret = sessionSecret })
	acct := s.createTestAccount(t, "alice.pds.test")
	es256 := mustCreateSession(t, s, acct.Did)
	s.config.SessionHS256 = true
	hs256 := mustCreateSession(t, s, acct.Did)

	private, err := s.privateKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	secret, err := hkdf.Key(sha256.New, private, nil, sessionSecretInfo, 32)
	if err != nil {
		t.Fatal(err)
	}
	b64 := base64.RawURLEncoding.EncodeToString
	mac := func(h crypto.Hash, secret []byte) func(text string) []byte {
		return func(text string) []byte {
			m := hmac.New(h.New, secret)
			m.Write([]byte(text))
			return m.Sum(nil)
		}
	}
	good := mac(crypto.SHA256, secret)
	ecdsaSignature := func(text string) []byte {
		sig, err := jwt.SigningMethodES256.Sign(text, s.privateKey)
		if err != nil {
			t.Fatal(err)
		}
		b, err := base64.RawURLEncoding.DecodeString(sig)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	forge := func(header, claims string, sign func(text string) []byte) string {
		text := b64([]byte(header)) + "." + b64([]byte(claims))
		return text + "." + b64(sign(text))
	}
	replace := func(text, from, to string) string {
		t.Helper()
		if !strings.Contains(text, from) {
			t.Fatalf("no %s in %s", from, text)
		}
		return strings.Replace(text, from, to, 1)
	}
	// What each request says to the two tokens of a session, with every setting, and also if
	// the token's signature were remembered.
	ask := func(name string, tokens []string, want string) {
		t.Helper()
		for _, setting := range []bool{false, true} {
			s.config.SessionHS256 = setting
			for i, token := range tokens {
				if token == "" {
					continue
				}
				verb, method := http.MethodGet, "com.atproto.server.getSession"
				if i == 1 {
					verb, method = http.MethodPost, "com.atproto.server.refreshSession"
				}
				code, body := bearer(s, verb, method, token)
				if got := fmt.Sprintf("%d %v", code, body["error"]); got != want {
					t.Errorf("%s, token %d: %s %v, want %s", name, i, got, body["message"], want)
				}
				if want == "200 <nil>" {
					continue
				}
				if s.sessionSigs.Has(s.sessionSignature(token)) || s.refreshSigs.Has(s.sessionSignature(token)) {
					t.Errorf("%s, token %d is remembered", name, i)
				}
			}
		}
	}
	const refused, accepted = "400 InvalidToken", "200 <nil>"
	both := func(sess *Session, change func(header, claims string) (string, string), sign func(string) []byte) []string {
		out := []string{sess.AccessToken, sess.RefreshToken}
		for i := range out {
			header, claims := tokenParts(t, out[i])
			header, claims = change(header, claims)
			out[i] = forge(header, claims, sign)
		}
		return out
	}
	same := func(header, claims string) (string, string) { return header, claims }

	// If these weren't accepted, the rest would show nothing.
	ask("signed with HS256 as the server does it", both(hs256, same, good), accepted)
	ask("signed with ES256 as the server does it", both(es256, same, ecdsaSignature), accepted)

	t.Run("secrets", func(t *testing.T) {
		der, err := x509.MarshalPKIXPublicKey(&s.privateKey.PublicKey)
		if err != nil {
			t.Fatal(err)
		}
		point, err := s.privateKey.PublicKey.Bytes()
		if err != nil {
			t.Fatal(err)
		}
		public, err := json.Marshal(s.publicJwk)
		if err != nil {
			t.Fatal(err)
		}
		keys := serve(s, http.MethodGet, "/oauth/jwks", "", nil).Body.String()
		if !strings.Contains(keys, b64(point[1:33])) {
			t.Fatalf("/oauth/jwks shows another key: %s", keys)
		}
		file, err := x509.MarshalECPrivateKey(s.privateKey)
		if err != nil {
			t.Fatal(err)
		}
		unlabeled, err := hkdf.Key(sha256.New, private, nil, "", 32)
		if err != nil {
			t.Fatal(err)
		}
		hash := sha256.Sum256(private)
		for name, key := range map[string][]byte{
			"empty":                              {},
			"the public key as DER":              der,
			"the public key as PEM":              pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}),
			"the public key as a JWK":            public,
			"the public key as it is served":     []byte(keys),
			"the public key as a point":          point,
			"the public key's coordinates":       point[1:],
			"the public key as a short point":    elliptic.MarshalCompressed(elliptic.P256(), s.privateKey.X, s.privateKey.Y),
			"the public key's first coordinate":  point[1:33],
			"the public key's ID":                []byte(s.publicKid),
			"COCOON_SESSION_SECRET":              []byte(sessionSecret),
			"the admin password":                 []byte(s.config.AdminPassword),
			"the private key itself":             private,
			"the private key as DER":             file,
			"the private key's hash":             hash[:],
			"derived without saying what for":    unlabeled,
			"the text that says what for":        []byte(sessionSecretInfo),
			"the secret as people write it down": []byte(b64(secret)),
		} {
			ask(name, both(hs256, same, mac(crypto.SHA256, key)), refused)
			// The same with the text of a token signed with ES256.
			ask(name+", from an ES256 token", both(es256, func(h, c string) (string, string) { return replace(h, "ES256", "HS256"), c }, mac(crypto.SHA256, key)), refused)
		}
	})

	t.Run("algorithms", func(t *testing.T) {
		none := func(string) []byte { return nil }
		alg := func(quoted string) func(string, string) (string, string) {
			return func(h, c string) (string, string) { return replace(h, `"HS256"`, quoted), c }
		}
		for name, c := range map[string]struct {
			alg  string
			sign func(string) []byte
		}{
			"none":                             {`"none"`, none},
			"None":                             {`"None"`, none},
			"an empty one":                     {`""`, good},
			"none, and signed":                 {`"none"`, good},
			"HS256 without a signature":        {`"HS256"`, none},
			"hs256":                            {`"hs256"`, good},
			"HS256 with a space":               {`"HS256 "`, good},
			"HS384":                            {`"HS384"`, mac(crypto.SHA384, secret)},
			"HS512":                            {`"HS512"`, mac(crypto.SHA512, secret)},
			"HS384 signed with HS256":          {`"HS384"`, good},
			"null":                             {`null`, good},
			"a list":                           {`["HS256"]`, good},
			"a list of both":                   {`["ES256","HS256"]`, good},
			"ES256, signed with HS256":         {`"ES256"`, good},
			"HS256, signed with ES256":         {`"HS256"`, ecdsaSignature},
			"ES256K, signed with ES256":        {`"ES256K"`, ecdsaSignature},
			"es256, signed with ES256":         {`"es256"`, ecdsaSignature},
			"ES384, signed with ES256":         {`"ES384"`, ecdsaSignature},
			"two, the last one is not HS256's": {`"HS256","alg":"none"`, good},
			"two, the last one is ES256":       {`"HS256","alg":"ES256"`, good},
		} {
			ask(name, both(hs256, alg(c.alg), c.sign), refused)
		}
		ask("no algorithm", both(hs256, func(h, c string) (string, string) { return replace(h, `,"alg":"HS256"`, ""), c }, good), refused)
	})

	t.Run("changed", func(t *testing.T) {
		other := s.createTestAccount(t, "bob.pds.test")
		for _, sess := range []*Session{hs256, es256} {
			for i, token := range []string{sess.AccessToken, sess.RefreshToken} {
				header, claims := tokenParts(t, token)
				signature := token[strings.LastIndexByte(token, '.'):]
				sig, err := base64.RawURLEncoding.DecodeString(signature[1:])
				if err != nil {
					t.Fatal(err)
				}
				bit := slices.Clone(sig)
				bit[10] ^= 1
				swapped := map[string]string{"HS256": "ES256", "ES256": "HS256"}[tokenAlg(t, token)]
				for name, changed := range map[string]string{
					"another account":      b64([]byte(header)) + "." + b64([]byte(replace(claims, acct.Did, other.Did))) + signature,
					"another scope":        b64([]byte(header)) + "." + b64([]byte(replace(claims, "com.atproto.", "com.atproto.x"))) + signature,
					"the other algorithm":  b64([]byte(replace(header, tokenAlg(t, token), swapped))) + "." + b64([]byte(claims)) + signature,
					"one bit":              token[:len(token)-len(signature)] + "." + b64(bit),
					"half the signature":   token[:len(token)-len(signature)] + "." + b64(sig[:len(sig)/2]),
					"without a signature":  token[:len(token)-len(signature)] + ".",
					"more behind it":       token + b64([]byte("more")),
					"the signature's text": token[:len(token)-len(signature)] + "." + b64([]byte(signature[1:])),
				} {
					tokens := make([]string, 2)
					tokens[i] = changed
					ask(fmt.Sprintf("%s, %s", tokenAlg(t, token), name), tokens, refused)
				}
			}
		}
	})

	// What is remembered of one kind says nothing about the other. HS256 tokens are never
	// looked for, so not even one that got there somehow is good.
	t.Run("remembered", func(t *testing.T) {
		if code, body := getSession(s, es256.AccessToken); code != 200 || !s.sessionSigs.Has(s.sessionSignature(es256.AccessToken)) {
			t.Fatal("the ES256 token isn't remembered:", code, body)
		}
		s.rememberTokens(es256)
		swap := both(es256, func(h, c string) (string, string) { return replace(h, "ES256", "HS256"), c }, ecdsaSignature)
		ask("a remembered one's header changed", swap, refused)
		forged := both(hs256, same, mac(crypto.SHA256, []byte("a guess")))
		for i, token := range slices.Concat(swap, forged) {
			s.sessionSigs.Add(s.sessionSignature(token))
			s.refreshSigs.Add(s.sessionSignature(token))
			call := getSession
			if i%2 == 1 {
				call = func(s *Server, token string) (int, map[string]any) {
					code, _, body := refresh(s, token)
					return code, body
				}
			}
			if code, body := call(s, token); code != 400 || body["error"] != "InvalidToken" {
				t.Errorf("token %d, put into the memory: %d %v", i, code, body)
			}
		}
	})

	// These are signed well. What they are for has to fit all the same.
	t.Run("types", func(t *testing.T) {
		typ := func(to string) func(string, string) (string, string) {
			return func(h, c string) (string, string) {
				for _, from := range []string{`"typ":"at+jwt"`, `"typ":"refresh+jwt"`} {
					h = strings.Replace(h, from, to, 1)
				}
				return h, c
			}
		}
		for _, to := range []string{`"typ":"JWT"`, `"typ":""`, `"typ":null`, `"x":1`, `"typ":"dpop+jwt"`, `"typ":"AT+JWT"`, `"typ":["at+jwt"]`} {
			ask(to, both(hs256, typ(to), good), refused)
		}
		tokens := both(hs256, typ(`"typ":"refresh+jwt"`), good)
		ask("an access token as refresh+jwt", []string{tokens[0], ""}, refused)
		tokens = both(hs256, typ(`"typ":"at+jwt"`), good)
		ask("a refresh token as at+jwt", []string{"", tokens[1]}, refused)
		ask("each for the other", []string{hs256.RefreshToken, hs256.AccessToken}, refused)
	})

	t.Run("claims", func(t *testing.T) {
		add := func(what string) func(string, string) (string, string) {
			return func(h, c string) (string, string) { return h, replace(c, "{", "{"+what+",") }
		}
		ask("bound to a key, as OAuth's are", both(hs256, add(`"cnf":{"jkt":"x"}`), good), refused)
		service := both(hs256, add(`"lxm":"com.atproto.server.getSession"`), good)
		ask("a service token's method", service, refused)
		for _, token := range service { // it may not get as far as this
			if _, err := s.parseSessionToken(token); !errors.Is(err, errNotSessionToken) {
				t.Errorf("a token with a service token's method: %v", err)
			}
		}
		ask("another server's", both(hs256, func(h, c string) (string, string) { return h, replace(c, testDid, "did:web:another.test") }, good), refused)
		ask("no server's", both(hs256, func(h, c string) (string, string) { return h, replace(c, `"aud"`, `"x"`) }, good), refused)
		ask("of several servers", both(hs256, func(h, c string) (string, string) { return h, replace(c, `"`+testDid+`"`, `["`+testDid+`"]`) }, good), refused)
		ask("no account", both(hs256, func(h, c string) (string, string) { return h, replace(c, `"sub"`, `"x"`) }, good), refused)
		ask("without an end", both(hs256, func(h, c string) (string, string) { return h, replace(c, `"exp"`, `"x"`) }, good), refused)
		past := fmt.Sprintf(`"exp":%d,"x":`, time.Now().Unix()-1)
		ask("expired", both(hs256, func(h, c string) (string, string) { return h, replace(c, `"exp":`, past) }, good), "400 ExpiredToken")
	})
	ask("in the end", []string{hs256.AccessToken, hs256.RefreshToken}, accepted)
}

// sessionMAC.read takes the tokens that this server signs. All others it leaves to those who
// read any token, even if their signature is right, so the two never say different things.
func TestReadOwnSessionTokens(t *testing.T) {
	s := newTestServer(t)
	s.config.SessionHS256 = true
	theirs := func(token string) *sessionClaims {
		c, err := s.parseSessionToken(token)
		if err != nil {
			return nil
		}
		return c
	}
	another := newTestServer(t).sessionMAC
	same := func(a, b *sessionClaims) bool { return a == b || a != nil && b != nil && *a == *b }
	now := time.Now()
	for _, scope := range []string{accessScope, appPassScope, appPassPrivilegedScope, takendownScope} {
		for _, did := range []string{"did:plc:abcdefghijklmnopqrstuvwx", "did:web:a.test%3A1"} {
			sess, err := s.signSessionTokens(&models.Session{ID: risingID(), Did: did, Scope: scope}, risingID(), now)
			if err != nil {
				t.Fatal(err)
			}
			for _, token := range []string{sess.AccessToken, sess.RefreshToken} {
				if c := s.sessionMAC.read(token, s.config.Did); c == nil || !same(c, theirs(token)) || c.Did != did {
					t.Errorf("%s: %+v, and read as any other token %+v", token, c, theirs(token))
				}
				for i := range token {
					changed := []byte(token)
					changed[i] ^= 1
					if c := s.sessionMAC.read(string(changed), s.config.Did); c != nil && !same(c, theirs(string(changed))) {
						t.Errorf("character %d changed: %+v", i, c)
					}
				}
				if c := s.sessionMAC.read(token, "did:web:another.test"); c != nil {
					t.Errorf("for another server: %+v", c)
				}
				if c := another.read(token, s.config.Did); c != nil {
					t.Errorf("with another key: %+v", c)
				}
			}
		}
	}

	sign := func(text string) string {
		return text + "." + base64.RawURLEncoding.EncodeToString(s.sessionMAC([]byte(text)))
	}
	write := func(header, claims string) string {
		return sign(header + "." + base64.RawURLEncoding.EncodeToString([]byte(claims)))
	}
	access := `{"scope":"com.atproto.access","aud":"` + testDid + `","sub":"did:plc:a","iat":1700000000,"exp":1700007200,"sid":"s"}`
	refresh := `{"scope":"com.atproto.refresh","aud":"` + testDid + `","sub":"did:plc:a","jti":"j","iat":1700000000,"exp":1700007200,"sid":"s"}`
	for header, claims := range map[string]string{hs256AccessHeader: access, hs256RefreshHeader: refresh} {
		token := write(header, claims)
		if c := s.sessionMAC.read(token, s.config.Did); c == nil || !same(c, theirs(token)) {
			t.Fatalf("%s: %+v, and read as any other token %+v", claims, c, theirs(token))
		}
	}
	// Each is an exchange in the claims of an access token. ok says whether they are a session's all the same.
	for _, tc := range []struct {
		what, from, to string
		ok             bool
	}{
		{"a claim twice", `"sub":"did:plc:a"`, `"sub":"did:plc:a","sub":"did:plc:b"`, true},
		{"a claim twice, at the end", `"sid":"s"`, `"sid":"s","sub":"did:plc:b"`, true},
		{"a name in capitals", `"sid":"s"`, `"sid":"s","SUB":"did:plc:b"`, true},
		{"a number as text", `1700007200`, `"1700007200"`, false},
		{"text as a number", `"did:plc:a"`, `1`, false},
		{"another claim", `"sid"`, `"x":1,"sid"`, true},
		{"another claim, at the end", `"s"}`, `"s","x":1}`, true},
		{"bound to a key", `"sid"`, `"cnf":{"jkt":"x"},"sid"`, false},
		{"a method", `"s"}`, `"s","lxm":"a.b.c"}`, false},
		{"for several", `"` + testDid + `"`, `["` + testDid + `"]`, false},
		{"for another", testDid, testDid + "x", false},
		{"no account", `"did:plc:a"`, `null`, false},
		{"an empty account", `"did:plc:a"`, `""`, false},
		{"no session", `"s"`, `null`, false},
		{"an empty session", `"s"`, `""`, false},
		{"no end", `1700007200`, `null`, false},
		{"an end with a fraction", `1700007200`, `1700007200.5`, true},
		{"an end with an exponent", `1700007200`, `17e8`, true},
		{"an end below zero", `1700007200`, `-1`, true},
		{"an end far away", `1700007200`, `9007199254740993`, true},
		{"an end that isn't a number", `1700007200`, `01700007200`, false},
		{"an end without digits", `1700007200`, ``, false},
		{"an issue time as text", `1700000000`, `"x"`, true},
		{"spaces", `,"sub"`, `, "sub"`, true},
		{"a space at the end", `"s"}`, `"s"} `, true},
		{"something at the end", `"s"}`, `"s"}x`, false},
		{"no end of the text", `"s"}`, `"s`, false},
		{"no end of the claims", `"s"}`, `"s"`, false},
		{"an escaped character", `did:plc:a`, `did:plc:\u0061`, true},
		{"an escaped quotation mark", `did:plc:a`, `did:plc:\"a`, true},
		{"not ASCII", `did:plc:a`, `did:plc:é`, true},
		{"not UTF-8", `did:plc:a`, "did:plc:\xff", true},
		{"a control character", `did:plc:a`, "did:plc:\n", false},
		{"in another order", `"sub":"did:plc:a","iat":1700000000`, `"iat":1700000000,"sub":"did:plc:a"`, true},
		{"a refresh token's scope", accessScope, refreshScope, false},
		{"an array", access, `[]`, false},
		{"nothing", access, ``, false},
	} {
		if !strings.Contains(access, tc.from) {
			t.Fatalf("%s: no %s", tc.what, tc.from)
		}
		token := write(hs256AccessHeader, strings.Replace(access, tc.from, tc.to, 1))
		if c := s.sessionMAC.read(token, s.config.Did); c != nil {
			t.Errorf("%s: %+v", tc.what, c)
		}
		if c := theirs(token); (c != nil) != tc.ok {
			t.Errorf("%s, read as any other token: %+v, want one: %v", tc.what, c, tc.ok)
		}
	}
	noID := strings.Replace(refresh, `"jti":"j",`, "", 1)
	for what, token := range map[string]string{
		"a refresh token without an ID":     write(hs256RefreshHeader, noID),
		"a refresh token with an empty one": write(hs256RefreshHeader, strings.Replace(refresh, `"j"`, `""`, 1)),
		"an access token as refresh+jwt":    write(hs256RefreshHeader, access),
		"a refresh token as at+jwt":         write(hs256AccessHeader, refresh),
		"another header":                    write(base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256","typ":"at+jwt"}`)), access),
		"four parts":                        sign(hs256AccessHeader + "." + base64.RawURLEncoding.EncodeToString([]byte(access)) + ".x"),
		"two parts":                         sign(hs256AccessHeader),
		"one part":                          hs256AccessHeader,
		"a dot at the end":                  hs256AccessHeader + ".",
		"no text":                           "",
	} {
		if c := s.sessionMAC.read(token, s.config.Did); c != nil {
			t.Errorf("%s: %+v", what, c)
		}
	}

	// And so for whatever else is between.
	r := rand.New(rand.NewPCG(1, 2))
	pieces := []string{`"`, `,`, `:`, `{`, `}`, `\`, ` `, `0`, `1`, `-`, `.`, `null`, `"sub":"x"`, `"jti":"j",`, `"exp":1`, `"a"`, `,"sid":"t"`, "\n", "\x7f", "é", refreshScope, `"cnf":1,`}
	taken := 0
	for range 100_000 {
		header, claims := hs256AccessHeader, access
		if r.IntN(2) == 0 {
			header, claims = hs256RefreshHeader, refresh
		}
		for range 1 + r.IntN(2) {
			from := r.IntN(len(claims) + 1)
			to := min(len(claims), from+r.IntN(3)*r.IntN(12))
			claims = claims[:from] + pieces[r.IntN(len(pieces))] + claims[to:]
		}
		token := write(header, claims)
		if c := s.sessionMAC.read(token, s.config.Did); c != nil {
			if taken++; !same(c, theirs(token)) {
				t.Fatalf("%s: %+v, and read as any other token %+v", claims, c, theirs(token))
			}
		}
	}
	if taken < 1000 {
		t.Errorf("only %d changed tokens were taken", taken)
	}
}

// Wherever a token of one kind is sent, the other gets the same answer.
func TestBothKindsOfSessionTokensAnswerAlike(t *testing.T) {
	s := newServerFromArgs(t, "test")
	acct := s.createTestAccount(t, "alice.pds.test")
	es256 := mustCreateSession(t, s, acct.Did)
	s.config.SessionHS256 = true
	hs256 := mustCreateSession(t, s, acct.Did)
	const xrpc = "/xrpc/com.atproto."
	statuses := map[int]int{}
	for _, scheme := range []string{"Bearer ", "bearer ", "DPoP ", "Basic ", "Token ", "Atproto-Space-Credential ", "", "Bearer  "} {
		for _, call := range []string{
			"GET " + getSessionPath, "POST " + xrpc + "server.refreshSession", "POST " + adminPath, "GET " + moderatorPath,
			"GET /xrpc/app.bsky.actor.getPreferences", "GET " + xrpc + "server.listAppPasswords",
			"GET " + xrpc + "server.getServiceAuth?aud=did:web:x.test", "GET " + xrpc + "space.listSpaces", "GET " + xrpc + "server.describeServer",
			"POST " + xrpc + "server.createAccount", "GET " + xrpc + "space.getBlob?space=at://" + acct.Did + "/space/x.y.z/a&repo=" + acct.Did + "&cid=x",
			"POST " + xrpc + "server.deleteSession",
		} {
			verb, path, _ := strings.Cut(call, " ")
			for _, kind := range []string{"access", "refresh"} {
				if kind == "refresh" && scheme != "Token " && strings.HasSuffix(path, "deleteSession") {
					continue // it would end the session
				}
				a, b := es256.AccessToken, hs256.AccessToken
				if kind == "refresh" {
					a, b = es256.RefreshToken, hs256.RefreshToken
				}
				want, _ := askWith(t, s, verb, path, scheme+a)
				got, _ := askWith(t, s, verb, path, scheme+b)
				if got != want {
					t.Errorf("%s with %sand an %s token: %v with HS256, and %v with ES256", call, scheme, kind, got, want)
				}
				statuses[got.status]++
			}
		}
	}
	if statuses[200] < 5 || statuses[400] < 5 || statuses[401] < 5 {
		t.Errorf("the requests show little: %v", statuses)
	}
}

// Whoever knows the secret can sign in as anybody. Nothing that the server prints has it.
func TestSessionSecretIsNotShown(t *testing.T) {
	var logs bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	before, output, flags := slog.Default(), log.Writer(), log.Flags()
	t.Cleanup(func() {
		slog.SetDefault(before)
		log.SetOutput(output) // SetDefault changes it too
		log.SetFlags(flags)
	})
	slog.SetDefault(logger)
	s := newServerFromArgsWithLogger(t, "test", logger, func(a *Args) { a.SessionHS256 = true })
	acct := s.createTestAccount(t, "alice.pds.test")
	private, err := s.privateKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	secret, err := hkdf.Key(sha256.New, private, nil, sessionSecretInfo, 32)
	if err != nil {
		t.Fatal(err)
	}
	if text := []byte("x"); !hmac.Equal(s.sessionMAC(text), func() []byte { m := hmac.New(sha256.New, secret); m.Write(text); return m.Sum(nil) }()) {
		t.Fatal("the server has another secret than this test looks for")
	}

	var shown strings.Builder
	sess := mustCreateSession(t, s, acct.Did)
	changed := sess.AccessToken[:len(sess.AccessToken)-4] + "AAAA"
	for _, token := range []string{sess.AccessToken, sess.RefreshToken, changed, "x.y.z"} {
		_, err := s.parseSessionToken(token)
		fmt.Fprintln(&shown, err)
	}
	for _, path := range []string{
		"/", "/robots.txt", "/oauth/jwks", "/.well-known/oauth-protected-resource", "/.well-known/oauth-authorization-server", "/.well-known/did.json",
		"/xrpc/_health", "/xrpc/com.atproto.server.describeServer", getSessionPath, "/metrics", "/debug/vars", "/debug/pprof/", "/account",
	} {
		for _, auth := range []string{"", "Bearer " + sess.AccessToken, "Bearer " + changed} {
			w := serve(s, http.MethodGet, path, "", map[string]string{"Authorization": auth})
			fmt.Fprintln(&shown, w.Code, w.Header(), w.Body)
		}
	}
	mustExec(t, s, "DROP TABLE sessions")
	if code, body := getSession(s, sess.AccessToken); code != 500 {
		t.Fatal(code, body)
	}
	if logs.Len() == 0 {
		t.Fatal("nothing was logged")
	}
	for _, format := range []string{"%v", "%+v", "%#v", "%s", "%x"} {
		fmt.Fprintf(&shown, format+"\n", s.sessionMAC)
		fmt.Fprintf(&shown, format+"\n", struct{ MAC sessionMAC }{s.sessionMAC})
	}
	s.logger.Error("the server", "mac", s.sessionMAC, "config", s.config)
	if _, err := json.Marshal(s.sessionMAC); err == nil {
		t.Error("it can be written as JSON")
	}
	shown.WriteString(logs.String())
	for name, form := range map[string]string{
		"raw": string(secret), "hex": hex.EncodeToString(secret), "base64": base64.StdEncoding.EncodeToString(secret)[:43],
		"base64url": base64.RawURLEncoding.EncodeToString(secret), "a list": strings.Trim(fmt.Sprint(secret), "[]"),
	} {
		if strings.Contains(shown.String(), form) || strings.Contains(shown.String(), strings.ToUpper(form)) {
			t.Errorf("the secret is shown (%s)", name)
		}
	}
}
