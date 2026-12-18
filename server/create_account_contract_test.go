package server

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"regexp"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/haileyok/cocoon/models"
	atcrypto "github.com/jcalabro/atmos/crypto"
)

func postCreateAccount(s *Server, authorization string, body map[string]any) (int, map[string]any) {
	b, _ := json.Marshal(body)
	r := httptest.NewRequest("POST", "/xrpc/com.atproto.server.createAccount", strings.NewReader(string(b)))
	r.Header.Set("Content-Type", "application/json")
	if authorization != "" {
		r.Header.Set("Authorization", authorization)
	}
	rec := httptest.NewRecorder()
	s.echo.ServeHTTP(rec, r)
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return rec.Code, out
}

// TestCreateAccountRefusals starts from a request with everything wrong and
// mends one thing at a time. Each time it must be told of what the reference
// looks at next, in its words (createAccount.ts, validateInputsForLocalPds).
func TestCreateAccountRefusals(t *testing.T) {
	w := newSignupWorld(t, signupDBs(t, "sqlite")(), "new")
	defer w.stopRelay()
	w.s.config.RequireInvite = true
	if did, failure := w.signUp(t.Context(), nil); failure != "" {
		t.Fatal(did, failure)
	}

	const brought = "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa"
	authorization := "Bearer x.y.z"
	body := map[string]any{"plcOp": map[string]any{}, "password": strings.Repeat("a", 257), "did": brought}
	const unsupported = "This email address is not supported, please use a different email."
	for _, step := range []struct {
		mend func()
		want string
	}{
		{func() {}, "401 BadJwt poorly formatted jwt"},
		{func() { authorization = "Token x" }, "400 InvalidToken Unsupported authorization type: Token"},
		{func() { authorization = "Bearer" }, "400 InvalidToken Malformed authorization header"},
		{func() { authorization = "Basic YTpi" }, "401 AuthenticationRequired Invalid authorization header"},
		{func() { authorization = "" }, `400 InvalidRequest Missing required key "handle" at $`},
		{func() { body["handle"] = "al.pds.test" }, `400 InvalidRequest Unsupported input: "plcOp"`},
		{func() { delete(body, "plcOp") }, "400 InvalidRequest Password too long. Maximum length is 256 characters."},
		{func() { body["password"] = strings.Repeat("a", 256) }, "400 InvalidInviteCode No invite code provided"},
		{func() { body["inviteCode"] = "" }, "400 InvalidInviteCode No invite code provided"},
		{func() { body["inviteCode"] = "nope" }, "400 InvalidRequest Email is required"},
		{func() { body["email"] = "" }, "400 InvalidRequest Email is required"},
		{func() { body["email"] = "nobody" }, "400 InvalidRequest " + unsupported},
		{func() { body["email"] = "nobody@mailinator.com" }, "400 InvalidRequest " + unsupported},
		{func() { body["email"] = strings.ToUpper(signupEmail) }, "400 InvalidHandle Handle too short"},
		{func() { body["handle"] = "a.b.pds.test" }, "400 InvalidHandle Invalid characters in handle"},
		{func() { body["handle"] = "averyveryverylonghandle.pds.test" }, "400 InvalidHandle Handle too long"},
		{func() { body["handle"] = "admin.pds.test" }, "400 HandleNotAvailable Reserved handle"},
		{func() { body["handle"] = "k1ke.pds.test" }, "400 InvalidHandle Inappropriate language in handle"},
		{func() { body["handle"] = strings.ToUpper(signupHandle) }, "400 InvalidInviteCode Provided invite code not available"},
		{func() { body["inviteCode"] = signupInvite }, "400 InvalidRequest Handle already taken: " + signupHandle},
		{func() { body["handle"] = "second.pds.test" }, "400 InvalidRequest Email already taken: " + strings.ToUpper(signupEmail)},
		{func() { body["email"] = "Second@test.invalid" }, "401 AuthenticationRequired Missing auth to create account with did: " + brought},
	} {
		step.mend()
		code, res := postCreateAccount(w.s, authorization, body)
		if got := fmt.Sprint(code, " ", res["error"], " ", res["message"]); got != step.want {
			t.Fatalf("%v:\n got %s\nwant %s", body, got, step.want)
		}
	}
	if n := w.s.inviteRemaining(t, signupInvite); n != 2 {
		t.Errorf("%d uses of the invite remain, want 2", n)
	}

	delete(body, "did")
	delete(body, "password") // optional
	code, res := postCreateAccount(w.s, "", body)
	if code != 200 {
		t.Fatalf("with nothing wrong: %d %v", code, res)
	}
	did := res["did"].(string)
	// The document is the one PLC has by then.
	doc, _ := res["didDoc"].(map[string]any)
	if doc["id"] != did || fmt.Sprint(doc["alsoKnownAs"]) != "[at://second.pds.test]" {
		t.Errorf("didDoc: %v", res["didDoc"])
	}
	repo := mustRepoActor(t, w.s, did)
	if repo.Email != "second@test.invalid" || repo.EmailVerificationCode == nil {
		t.Fatalf("%+v", repo.Repo)
	}
	// The apps let people type no other form.
	if !regexp.MustCompile(`^[A-Z2-7]{5}-[A-Z2-7]{5}$`).MatchString(*repo.EmailVerificationCode) {
		t.Errorf("code %q", *repo.EmailVerificationCode)
	}
	for _, pw := range []string{"", "a", strings.Repeat("a", 256)} {
		if code, res := w.post(t.Context(), "com.atproto.server.createSession", "", map[string]string{"identifier": did, "password": pw}); code == 200 {
			t.Errorf("an account without a password signs in with %q: %v", pw, res)
		}
	}
	if n := w.s.inviteRemaining(t, signupInvite); n != 1 {
		t.Errorf("%d uses of the invite remain, want 1", n)
	}
}

// TestCreateAccountUsesAnInviteThatIsNotRequired: a code that is sent must be
// good and is used up, also where none is needed. It is then the last thing
// checked, where a required one comes before the handle and the address.
func TestCreateAccountUsesAnInviteThatIsNotRequired(t *testing.T) {
	w := newSignupWorld(t, signupDBs(t, "sqlite")(), "new")
	defer w.stopRelay()
	w.s.config.RequireInvite = false
	if _, failure := w.signUp(t.Context(), map[string]any{"inviteCode": "nope"}); failure != signupInviteTaken {
		t.Errorf("a code that doesn't exist: %q", failure)
	}
	if n := w.count("pending_signups", "true"); n != 0 {
		t.Errorf("a code that doesn't exist: %d DIDs made", n)
	}
	if _, failure := w.signUp(t.Context(), nil); failure != "" {
		t.Fatal(failure)
	}
	if _, failure := w.signUp(t.Context(), map[string]any{"inviteCode": "nope"}); failure != "400 Handle already taken: "+signupHandle {
		t.Errorf("a taken handle, and a code that doesn't exist: %q", failure)
	}
	if n := w.s.inviteRemaining(t, signupInvite); n != 2 {
		t.Errorf("%d uses remain, want 2", n)
	}
}

// TestCreateAccountSaysWhatIsWrongWithAServiceToken, with the names and texts
// of the reference's verifyJwt, whether or not the request names a DID.
func TestCreateAccountSaysWhatIsWrongWithAServiceToken(t *testing.T) {
	const lxm = "com.atproto.server.createAccount"
	w := newSignupWorld(t, signupDBs(t, "sqlite")(), "brought")
	defer w.stopRelay()
	other, err := atcrypto.GenerateK256()
	if err != nil {
		t.Fatal(err)
	}
	// Its key was just fetched again, so a bad signature is final.
	w.s.serviceAuthRefresh.take(broughtDid, time.Now())
	good := map[string]any{"iss": broughtDid, "aud": testDid, "lxm": lxm, "exp": time.Now().Add(time.Minute).Unix()}
	claims := func(changes map[string]any) map[string]any {
		c := maps.Clone(good)
		maps.Copy(c, changes)
		for k, v := range c {
			if v == nil {
				delete(c, k)
			}
		}
		return c
	}
	header := map[string]any{"typ": "JWT", "alg": "ES256K"}
	for name, tc := range map[string]struct {
		token string
		want  string
	}{
		"another key":      {signJWTWithHeader(t, other, header, good), "BadJwtSignature jwt signature does not match jwt issuer"},
		"another audience": {signJWTWithHeader(t, w.broughtKey, header, claims(map[string]any{"aud": "did:web:else.test"})), "BadJwtAudience jwt audience does not match service did"},
		"another method":   {signJWTWithHeader(t, w.broughtKey, header, claims(map[string]any{"lxm": "com.atproto.repo.uploadBlob"})), `BadJwtLexiconMethod bad jwt lexicon method ("lxm"). must match: ` + lxm},
		"no method":        {signJWTWithHeader(t, w.broughtKey, header, claims(map[string]any{"lxm": nil})), `BadJwtLexiconMethod missing jwt lexicon method ("lxm"). must match: ` + lxm},
		"expired":          {signJWTWithHeader(t, w.broughtKey, header, claims(map[string]any{"exp": 1})), "JwtExpired jwt expired"},
		"no expiry":        {signJWTWithHeader(t, w.broughtKey, header, claims(map[string]any{"exp": nil})), "BadJwt poorly formatted jwt"},
		"an access token":  {signJWTWithHeader(t, w.broughtKey, map[string]any{"typ": "at+jwt", "alg": "ES256K"}, good), `BadJwtType Invalid jwt type "at+jwt"`},
		"another curve":    {signJWTWithHeader(t, w.broughtKey, map[string]any{"typ": "JWT", "alg": "HS256"}, good), "BadJwtSignature could not verify jwt signature"},
		"no did":           {signJWTWithHeader(t, w.broughtKey, header, claims(map[string]any{"iss": "nobody"})), "BadJwtIss jwt iss is not a valid did"},
		"an unknown did":   {signJWTWithHeader(t, w.broughtKey, header, claims(map[string]any{"iss": "did:plc:zzzzzzzzzzzzzzzzzzzzzzzz"})), "AuthenticationRequired could not resolve iss did"},
	} {
		for _, did := range []any{broughtDid, nil} {
			body := map[string]any{"handle": signupHandle, "email": signupEmail, "password": signupPassword, "inviteCode": signupInvite}
			if did != nil {
				body["did"] = did
			}
			code, res := postCreateAccount(w.s, "Bearer "+tc.token, body)
			if got := fmt.Sprint(res["error"], " ", res["message"]); code != http.StatusUnauthorized || got != tc.want {
				t.Errorf("%s: %d %s, want 401 %s", name, code, got, tc.want)
			}
		}
	}
	var accounts int64
	if err := w.s.db.Client().Model(&models.Repo{}).Count(&accounts).Error; err != nil || accounts != 0 {
		t.Errorf("%d accounts were made (%v)", accounts, err)
	}
	if _, failure := w.signUp(t.Context(), nil); failure != "" {
		t.Errorf("with a good token: %s", failure)
	}
}

// TestCreateAccountLooksUpNoHandleForStrangers: a handle elsewhere is looked up
// only for someone who has proved to hold the DID.
func TestCreateAccountLooksUpNoHandleForStrangers(t *testing.T) {
	w := newSignupWorld(t, signupDBs(t, "sqlite")(), "brought")
	defer w.stopRelay()
	w.s.passport = nil // a lookup would panic
	code, res := postCreateAccount(w.s, "", map[string]any{"handle": "alice.example.com", "email": signupEmail, "inviteCode": signupInvite, "did": broughtDid})
	if want := "Missing auth to create account with did: " + broughtDid; code != 401 || res["message"] != want {
		t.Errorf("%d %v, want 401 %s", code, res, want)
	}
}

// TestSignupInHandleDomainAsksNobody: who runs the server says who has a name under its
// handle domains, as in the reference. So a signup doesn't ask the network for one, and
// doesn't wait for a network that never answers.
func TestSignupInHandleDomainAsksNobody(t *testing.T) {
	for _, kind := range signupKinds {
		t.Run(kind, func(t *testing.T) {
			w := newSignupWorld(t, signupDBs(t, "sqlite")(), kind)
			defer w.stopRelay()
			var asked atomic.Int32
			w.lookUp = func(ctx context.Context, name string) ([]string, error) {
				asked.Add(1)
				<-ctx.Done()
				return nil, ctx.Err()
			}
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			if _, failure := w.signUp(ctx, nil); failure != "" {
				t.Error(failure)
			}
			if n := asked.Load(); n != 0 {
				t.Errorf("%d questions to the network", n)
			}
		})
	}
}

// TestSignupWithHandleElsewhere: a handle outside the handle domains has to name the DID
// that the account brings. As in the reference, that comes before whether it is taken here.
func TestSignupWithHandleElsewhere(t *testing.T) {
	const (
		handle     = "alice.custom.com"
		txt        = "_atproto." + handle + "."
		unresolved = "400 External handle did not resolve to DID"
	)
	for _, tc := range []struct {
		name  string
		names string // the DID that the handle has in DNS
		taken bool   // by an account here
		want  string
		asked []string
	}{
		{"names nobody", "", false, unresolved, []string{txt, handle}},
		{"names someone else", "did:plc:cccccccccccccccccccccccc", false, unresolved, []string{txt}},
		{"names the DID", broughtDid, false, "", []string{txt}},
		{"taken, names nobody", "", true, unresolved, []string{txt, handle}},
		{"taken, names the DID", broughtDid, true, "400 Handle already taken: " + handle, []string{txt}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := newSignupWorld(t, signupDBs(t, "sqlite")(), "brought")
			defer w.stopRelay()
			if tc.taken {
				w.s.createTestAccount(t, handle)
			}
			var asked []string
			w.lookUp = func(_ context.Context, name string) ([]string, error) {
				asked = append(asked, name)
				if tc.names == "" {
					return nil, &net.DNSError{IsNotFound: true}
				}
				return []string{"did=" + tc.names}, nil
			}
			if _, failure := w.signUp(t.Context(), map[string]any{"handle": handle}); failure != tc.want {
				t.Errorf("%q, want %q", failure, tc.want)
			}
			if !slices.Equal(asked, tc.asked) {
				t.Errorf("asked for %q, want %q", asked, tc.asked)
			}
		})
	}
}
