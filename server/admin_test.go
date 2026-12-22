package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"net/url"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/haileyok/cocoon/internal/firehose"
	"github.com/haileyok/cocoon/internal/password"
	"github.com/haileyok/cocoon/models"
)

// admin sends a request as the operator: a POST of body, or a GET without one.
// It returns the body as JSON, in which times are "T".
func (w *signupWorld) admin(nsid string, body any) (int, string) {
	w.t.Helper()
	var rec *httptest.ResponseRecorder
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			w.t.Fatal(err)
		}
		rec = w.adminPost(nsid, string(b))
	} else {
		rec = httptest.NewRecorder()
		r := httptest.NewRequest("GET", "/xrpc/"+nsid, nil)
		r.SetBasicAuth("admin", w.s.config.AdminPassword)
		w.s.echo.ServeHTTP(rec, r)
	}
	return rec.Code, anyTime.ReplaceAllString(strings.TrimSpace(rec.Body.String()), `"T"`)
}

func (w *signupWorld) adminPost(nsid, body string) *httptest.ResponseRecorder {
	r := httptest.NewRequest("POST", "/xrpc/"+nsid, strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	r.SetBasicAuth("admin", w.s.config.AdminPassword)
	rec := httptest.NewRecorder()
	w.s.echo.ServeHTTP(rec, r)
	return rec
}

var anyTime = regexp.MustCompile(`"20\d\d-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z"`)

// get is an account's GET.
func (w *signupWorld) get(nsid, token string) (int, string) {
	w.t.Helper()
	r := httptest.NewRequest("GET", "/xrpc/"+nsid, nil)
	r.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	w.s.echo.ServeHTTP(rec, r)
	return rec.Code, anyTime.ReplaceAllString(strings.TrimSpace(rec.Body.String()), `"T"`)
}

// expect compares an answer with one that may name the account's DID as DID.
func (w *signupWorld) expect(what, did string, code int, body string, wantCode int, want string) {
	w.t.Helper()
	body = strings.ReplaceAll(body, did, "DID")
	if code != wantCode || !sameBody(body, want) {
		w.t.Errorf("%s:\n got %d %s\nwant %d %s", what, code, body, wantCode, want)
	}
}

func sameBody(a, b string) bool {
	var x, y any
	if json.Unmarshal([]byte(a), &x) != nil || json.Unmarshal([]byte(b), &y) != nil {
		return a == b
	}
	return reflect.DeepEqual(x, y)
}

func eachAdminWorld(t *testing.T, run func(t *testing.T, w *signupWorld, did, token string)) {
	eachBackend(t, func(t *testing.T, backend string) {
		w, did, token := signedUp(t, signupDBs(t, backend)())
		defer w.stopRelay()
		run(t, w, did, token)
	})
}

// TestInviteCodeHistory: an operator sees who used which code, and codes can be
// taken back.
func TestInviteCodeHistory(t *testing.T) {
	eachAdminWorld(t, func(t *testing.T, w *signupWorld, did, token string) {
		ctx := context.Background()
		use := fmt.Sprintf(`{"usedBy":"DID","usedAt":"T"}`)
		first := `{"code":"` + signupInvite + `","available":3,"disabled":false,"forAccount":"","createdBy":"admin","createdAt":"1970-01-01T00:00:00.000Z","uses":[` + use + `]}`
		code, body := w.admin("com.atproto.admin.getInviteCodes", nil)
		w.expect("a used code", did, code, body, 200, `{"cursor":"0::`+signupInvite+`","codes":[`+first+`]}`)

		code, body = w.admin("com.atproto.server.createInviteCodes", map[string]any{"codeCount": 2, "useCount": 1, "forAccounts": []string{did}})
		var made ComAtprotoServerCreateInviteCodesResponse
		if err := json.Unmarshal([]byte(body), &made); err != nil || code != 200 || len(made.Codes) != 1 || made.Codes[0].Account != did || len(made.Codes[0].Codes) != 2 {
			t.Fatalf("createInviteCodes: %d %s", code, body)
		}
		codes := made.Codes[0].Codes
		if want := regexp.MustCompile(`^` + strings.ReplaceAll(testHostname, ".", "-") + `-[a-z2-7]{5}-[a-z2-7]{5}$`); !want.MatchString(codes[0]) {
			t.Errorf("a code is %q", codes[0])
		}
		view := func(code, uses string) string {
			return `{"code":"` + code + `","available":1,"disabled":false,"forAccount":"DID","createdBy":"admin","createdAt":"T","uses":[` + uses + `]}`
		}

		// The account sees its own, the unused ones unless it asks.
		if other, failure := w.signUp(ctx, map[string]any{"handle": "two." + signupHandle[strings.Index(signupHandle, ".")+1:], "email": "two@example.com", "inviteCode": codes[0]}); failure != "" {
			t.Fatal(failure)
		} else {
			used := `{"usedBy":"` + other + `","usedAt":"T"}`
			want := []string{view(codes[0], used), view(codes[1], "")}
			if codes[1] < codes[0] {
				want[0], want[1] = want[1], want[0]
			}
			code, body = w.get("com.atproto.server.getAccountInviteCodes?createAvailable=false", token)
			w.expect("all of the account's codes", did, code, body, 200, `{"codes":[`+strings.Join(want, ",")+`]}`)
			code, body = w.get("com.atproto.server.getAccountInviteCodes?includeUsed=false", token)
			w.expect("the account's unused codes", did, code, body, 200, `{"codes":[`+view(codes[1], "")+`]}`)

			// And the operator sees both sides.
			code, body = w.admin("com.atproto.admin.getAccountInfo?did="+other, nil)
			w.expect("the invited account", did, code, body, 200, `{"did":"`+other+`","handle":"two.`+signupHandle[strings.Index(signupHandle, ".")+1:]+`","email":"two@example.com","indexedAt":"T","invitedBy":`+view(codes[0], used)+`,"invites":[],"invitesDisabled":false}`)
		}

		// Nobody can use a disabled code, or one of an account taken down.
		for name, change := range map[string]func(undo bool){
			"disabled": func(undo bool) {
				if undo {
					w.s.db.Client().Exec("UPDATE invite_codes SET disabled = ?", false)
				} else if code, body := w.admin("com.atproto.admin.disableInviteCodes", map[string]any{"codes": []string{codes[1], "unknown"}}); code != 200 {
					t.Fatalf("disableInviteCodes: %d %s", code, body)
				}
			},
			"disabled by account": func(undo bool) {
				if undo {
					w.s.db.Client().Exec("UPDATE invite_codes SET disabled = ?", false)
				} else if code, body := w.admin("com.atproto.admin.disableInviteCodes", map[string]any{"accounts": []string{did}}); code != 200 {
					t.Fatalf("disableInviteCodes: %d %s", code, body)
				}
			},
			"taken down": func(undo bool) {
				if err := w.s.setRepoTakedown(ctx, did, !undo, nil); err != nil {
					t.Fatal(err)
				}
			},
		} {
			change(false)
			if _, failure := w.signUp(ctx, map[string]any{"handle": "three." + signupHandle[strings.Index(signupHandle, ".")+1:], "email": "three@example.com", "inviteCode": codes[1]}); failure != "400 Provided invite code not available" {
				t.Errorf("%s: signing up with the code: %q", name, failure)
			}
			// Also when it happens after the first look.
			if ok, err := w.s.consumeInviteCode(ctx, codes[1]); ok || err != nil {
				t.Errorf("%s: the code was used: %v %v", name, ok, err)
			}
			change(true)
		}
		code, body = w.admin("com.atproto.admin.disableInviteCodes", map[string]any{"accounts": []string{"admin"}})
		w.expect("disabling the admin's codes", did, code, body, 400, `{"error":"InvalidRequest","message":"cannot disable admin invite codes"}`)
	})
}

// TestInviteCodesAcrossVersions: a version from before codes had a history can
// use the database before and after this one.
func TestInviteCodesAcrossVersions(t *testing.T) {
	eachAdminWorld(t, func(t *testing.T, w *signupWorld, did, _ string) {
		conn := w.s.db.Client()
		const byOldVersion = "INSERT INTO invite_codes (did, code, remaining_use_count) VALUES ('admin', ?, 2)"
		for _, stmt := range []string{
			"DROP TABLE invite_codes", "DROP TABLE invite_code_uses",
			"CREATE TABLE invite_codes (code text PRIMARY KEY, did text, remaining_use_count bigint)",
		} {
			if err := conn.Exec(stmt).Error; err != nil {
				t.Fatal(err)
			}
		}
		if err := conn.Exec(byOldVersion, "before").Error; err != nil {
			t.Fatal(err)
		}
		if err := conn.AutoMigrate(&models.InviteCode{}, &models.InviteCodeUse{}); err != nil {
			t.Fatal(err)
		}
		if err := conn.Exec(byOldVersion, "after").Error; err != nil {
			t.Fatal(err)
		}
		view := func(code string) string {
			return `{"code":"` + code + `","available":2,"disabled":false,"forAccount":"admin","createdBy":"admin","createdAt":"1970-01-01T00:00:00.000Z","uses":[]}`
		}
		code, body := w.admin("com.atproto.admin.getInviteCodes", nil)
		w.expect("codes of an older version", did, code, body, 200, `{"cursor":"0::after","codes":[`+view("before")+`,`+view("after")+`]}`)
		for _, code := range []string{"before", "after"} {
			if ok, err := w.s.consumeInviteCode(context.Background(), code); !ok || err != nil {
				t.Errorf("using the code %s: %v %v", code, ok, err)
			}
		}
	})
}

// TestInviteCodePages: both orders list every code once.
func TestInviteCodePages(t *testing.T) {
	eachAdminWorld(t, func(t *testing.T, w *signupWorld, did, _ string) {
		for i := range 7 {
			// Pairs share a time and a number of uses.
			code := models.InviteCode{Code: fmt.Sprint("code", i), Did: "admin", RemainingUseCount: 1, CreatedAt: fmt.Sprintf("2026-01-0%dT00:00:00.000Z", i/2+1)}
			if err := w.s.db.Create(context.Background(), &code, nil).Error; err != nil {
				t.Fatal(err)
			}
			for use := range i / 2 {
				if err := w.s.db.Create(context.Background(), &models.InviteCodeUse{Code: code.Code, UsedBy: fmt.Sprint(use), UsedAt: "x"}, nil).Error; err != nil {
					t.Fatal(err)
				}
			}
		}
		for _, sort := range []string{"recent", "usage"} {
			var got []string
			for cursor, pages := "", 0; ; pages++ {
				code, body := w.admin("com.atproto.admin.getInviteCodes?limit=3&sort="+sort+"&cursor="+url.QueryEscape(cursor), nil)
				var page struct {
					Cursor string
					Codes  []struct{ Code string }
				}
				if err := json.Unmarshal([]byte(body), &page); err != nil || code != 200 || pages > 5 {
					t.Fatalf("%s: %d %s", sort, code, body)
				}
				for _, c := range page.Codes {
					got = append(got, c.Code)
				}
				if cursor = page.Cursor; cursor == "" {
					break
				}
			}
			want := "code6 code5 code4 code3 code2 code1 code0 " + signupInvite
			if sort == "usage" { // the first account used one
				want = "code6 code5 code4 " + signupInvite + " code3 code2 code1 code0"
				if signupInvite < "code3" {
					want = "code6 code5 code4 code3 code2 " + signupInvite + " code1 code0"
				}
			}
			if strings.Join(got, " ") != want {
				t.Errorf("%s:\n got %v\nwant %s", sort, got, want)
			}
		}
		for query, want := range map[string]string{
			"sort=oldest": "unknown sort method: oldest", "cursor=x": "Malformed cursor", "cursor=x::y": "Malformed cursor", "cursor=1::2::3": "Malformed cursor",
		} {
			code, body := w.admin("com.atproto.admin.getInviteCodes?"+query, nil)
			w.expect(query, did, code, body, 400, `{"error":"InvalidRequest","message":"`+want+`"}`)
		}
	})
}

// TestAdminAccountMethods: what an operator can see and change of an account,
// in the reference's words.
func TestAdminAccountMethods(t *testing.T) {
	eachAdminWorld(t, func(t *testing.T, w *signupWorld, did, token string) {
		ctx := context.Background()
		w.s.config.RequireInvite = false
		info := func(what, more string) {
			t.Helper()
			code, body := w.admin("com.atproto.admin.getAccountInfo?did="+did, nil)
			acct := mustRepoActor(t, w.s, did)
			w.expect(what, did, code, body, 200, `{"did":"DID","handle":"`+acct.Handle+`","email":"`+acct.Email+`","indexedAt":"T"`+more+`}`)
		}
		ok := func(nsid string, body map[string]any) {
			t.Helper()
			if code, res := w.admin(nsid, body); code != 200 || res != "" {
				t.Errorf("%s %v: %d %s", nsid, body, code, res)
			}
		}
		refuses := func(nsid string, body map[string]any, want string) {
			t.Helper()
			code, res := w.admin(nsid, body)
			w.expect(fmt.Sprint(nsid, body), did, code, res, 400, want)
		}
		const nobody = "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa"

		info("a new account", `,"invitesDisabled":false`)
		code, body := w.admin("com.atproto.admin.getAccountInfo?did="+nobody, nil)
		w.expect("no account", did, code, body, 400, `{"error":"NotFound","message":"Account not found"}`)
		code, body = w.admin("com.atproto.admin.getAccountInfos?dids="+nobody+"&dids="+did, nil)
		if acct := mustRepoActor(t, w.s, did); code != 200 || !sameBody(strings.ReplaceAll(body, did, "DID"), `{"infos":[{"did":"DID","handle":"`+acct.Handle+`","email":"`+acct.Email+`","indexedAt":"T","invitesDisabled":false}]}`) {
			t.Errorf("getAccountInfos: %d %s", code, body)
		}
		ok("com.atproto.admin.disableAccountInvites", map[string]any{"account": did})
		info("invites disabled", `,"invitesDisabled":true`)
		ok("com.atproto.admin.enableAccountInvites", map[string]any{"account": did})
		ok("com.atproto.admin.enableAccountInvites", map[string]any{"account": nobody})
		info("invites enabled", `,"invitesDisabled":false`)

		// Email. The new address is unconfirmed, and what was mailed to the
		// old one is worth nothing.
		if err := w.s.db.Client().Model(&models.Repo{}).Where("did = ?", did).Updates(map[string]any{
			"email_confirmed_at": time.Now().UTC(), "password_reset_code": "X", "password_reset_code_expires_at": time.Now().Add(time.Hour), "two_factor_type": models.TwoFactorTypeEmail,
		}).Error; err != nil {
			t.Fatal(err)
		}
		info("confirmed", `,"invitesDisabled":false,"emailConfirmedAt":"T"`)
		ok("com.atproto.admin.updateAccountEmail", map[string]any{"account": strings.ToUpper(signupHandle), "email": "New@example.com"})
		if acct := mustRepoActor(t, w.s, did); acct.Email != "new@example.com" || acct.PasswordResetCode != nil || acct.TwoFactorType != models.TwoFactorTypeNone {
			t.Errorf("after updateAccountEmail: %q, code %v, second factor %v", acct.Email, acct.PasswordResetCode, acct.TwoFactorType)
		}
		info("a new address", `,"invitesDisabled":false`)
		refuses("com.atproto.admin.updateAccountEmail", map[string]any{"account": nobody, "email": "x@example.com"}, `{"error":"InvalidRequest","message":"Account does not exist: `+nobody+`"}`)
		if err := w.s.db.Create(ctx, &models.Repo{Did: nobody, Email: "taken@example.com"}, nil).Error; err != nil {
			t.Fatal(err)
		}
		refuses("com.atproto.admin.updateAccountEmail", map[string]any{"account": did, "email": "TAKEN@example.com"}, `{"error":"InvalidRequest","message":"This email address is already in use, please use a different email."}`)

		// Password: the old one and the sessions end.
		ok("com.atproto.admin.updateAccountPassword", map[string]any{"did": did, "password": "the operator's"})
		if !password.Matches(mustRepoActor(t, w.s, did).Password, "the operator's") {
			t.Error("the password is another")
		}
		if code, _ := w.get("com.atproto.server.getSession", token); code == 200 {
			t.Error("a session from before still works")
		}
		refuses("com.atproto.admin.updateAccountPassword", map[string]any{"did": did, "password": strings.Repeat("x", 257)}, `{"error":"InvalidRequest","message":"Invalid password length."}`)
		ok("com.atproto.admin.updateAccountPassword", map[string]any{"did": "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb", "password": "x"})

		// Handle: a reserved name is the operator's to give.
		reserved := "admin" + signupHandle[strings.Index(signupHandle, "."):]
		w.plc.data = nil
		ok("com.atproto.admin.updateAccountHandle", map[string]any{"did": did, "handle": reserved})
		if got := mustRepoActor(t, w.s, did).Handle; got != reserved {
			t.Errorf("the handle is %s", got)
		}
		if types := eventTypesFor(t, w.s, did); types[len(types)-1] != firehose.TypeIdentity {
			t.Errorf("the handle was not announced: %v", types)
		}
		refuses("com.atproto.admin.updateAccountHandle", map[string]any{"did": did, "handle": "no" + signupHandle[strings.Index(signupHandle, "."):]}, `{"error":"InvalidHandle","message":"Handle too short"}`)
		refuses("com.atproto.admin.updateAccountHandle", map[string]any{"did": "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb", "handle": reserved}, `{"error":"InvalidRequest","message":"Account not found"}`)

		// Mail.
		code, body = w.admin("com.atproto.admin.sendEmail", map[string]any{"recipientDid": did, "senderDid": did, "content": "<p>hi</p>"})
		w.expect("sendEmail without a mail server", did, code, body, 200, `{"sent":false}`)
		refuses("com.atproto.admin.sendEmail", map[string]any{"recipientDid": "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb", "senderDid": did, "content": "x"}, `{"error":"InvalidRequest","message":"Recipient not found"}`)

		if err := w.s.setRepoDeactivated(ctx, did, true); err != nil {
			t.Fatal(err)
		}
		info("deactivated", `,"invitesDisabled":false,"deactivatedAt":"T"`)
		if err := w.s.setRepoDeactivated(ctx, did, false); err != nil {
			t.Fatal(err)
		}
		info("active again", `,"invitesDisabled":false`)

		// Deletion, whether or not there is an account.
		ok("com.atproto.admin.deleteAccount", map[string]any{"did": did})
		if exists, err := w.s.accountExists(ctx, did); err != nil || exists {
			t.Errorf("after deleteAccount: %v %v", exists, err)
		}
		ok("com.atproto.admin.deleteAccount", map[string]any{"did": did})
		if err := w.s.removeDeletedEvents(ctx); err != nil {
			t.Fatal(err)
		}
		if types := eventTypesFor(t, w.s, did); len(types) != 1 || types[0] != firehose.TypeAccount {
			t.Errorf("after deleting it twice its events are %v", types)
		}
	})
}

// TestHTMLText: the plain part of an operator's mail.
func TestHTMLText(t *testing.T) {
	for in, want := range map[string]string{
		"hello": "hello",
		"<style>p{}</style><p>Dear &amp; <b>all</b>,</p><p>see\n<a href=\"https://x.test/?a=1&amp;b\">this</a></p>": "Dear & all,\n\nsee <https://x.test/?a=1&b> this",
	} {
		if got := htmlText(in); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}

// TestCheckSignupQueue: there is no queue.
func TestCheckSignupQueue(t *testing.T) {
	w, did, token := signedUp(t, signupDBs(t, "sqlite")())
	defer w.stopRelay()
	code, body := w.get("com.atproto.temp.checkSignupQueue", token)
	w.expect("checkSignupQueue", "-", code, body, 200, `{"activated":true}`)

	r := httptest.NewRequest("GET", "/xrpc/com.atproto.temp.checkSignupQueue", nil)
	setProxyTestOAuth(t, w.s, r, did, "atproto transition:generic")
	if err := w.s.db.Client().Exec("UPDATE oauth_tokens SET session_version = (SELECT session_version FROM repos WHERE did = sub)").Error; err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	w.s.echo.ServeHTTP(rec, r)
	w.expect("checkSignupQueue with OAuth", "-", rec.Code, rec.Body.String(), 403, `{"error":"Forbidden","message":"OAuth credentials are not supported for this endpoint"}`)
}

// TestRecommendedDidCredentials: rotation keys are PLC's alone.
func TestRecommendedDidCredentials(t *testing.T) {
	w, did, _ := signedUp(t, signupDBs(t, "sqlite")())
	defer w.stopRelay()
	for _, tc := range []struct {
		did       string
		rotations int
	}{{did, 1}, {"did:web:alice.test", 0}} {
		acct := mustRepoActor(t, w.s, did)
		acct.Repo.Did = tc.did
		c, rec := newRequestContext("GET", "/xrpc/com.atproto.identity.getRecommendedDidCredentials", "", nil)
		c.Set("repo", acct)
		if err := w.s.handleGetRecommendedDidCredentials(c); err != nil {
			t.Fatal(err)
		}
		var creds map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &creds); err != nil {
			t.Fatal(err)
		}
		keys, _ := creds["rotationKeys"].([]any)
		if _, has := creds["rotationKeys"]; len(keys) != tc.rotations || has != (tc.rotations > 0) {
			t.Errorf("%s: %s", tc.did, rec.Body)
		}
	}
}

// TestDeactivateAccountInput: a body that isn't one is the client's mistake.
func TestDeactivateAccountInput(t *testing.T) {
	w, did, token := signedUp(t, signupDBs(t, "sqlite")())
	defer w.stopRelay()
	for body, want := range map[string]int{
		``: 400, `[]`: 400, `{"deleteAfter":"soon"}`: 400, `{"deleteAfter":"2027-01-01T00:00:00Z"}`: 200, `{}`: 200,
	} {
		rec := serve(w.s, "POST", "/xrpc/com.atproto.server.deactivateAccount", body, map[string]string{"Authorization": "Bearer " + token, "Content-Type": "application/json"})
		if rec.Code != want {
			t.Errorf("%q: %d %s", body, rec.Code, rec.Body)
		}
		if got := mustRepoActor(t, w.s, did).Deactivated; got != (want == 200) {
			t.Errorf("%q: deactivated is %v", body, got)
		}
		if err := w.s.setRepoDeactivated(context.Background(), did, false); err != nil {
			t.Fatal(err)
		}
	}
}
