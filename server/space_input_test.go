package server

import (
	"net/http"
	"net/url"
	"testing"
	"time"
)

// The reference checks a space method's input against its lexicon and answers
// with that check's message. The expected messages here are what the reference
// at 941254a answered to the same requests.

func expectMessage(t *testing.T, r xres, status int, name, message string) {
	t.Helper()
	expectErr(t, r, status, name)
	if r.message() != message {
		t.Fatalf("message %q, want %q", r.message(), message)
	}
}

func TestSpaceBodyFollowsLexicon(t *testing.T) {
	n := newSpaceNet(t)
	alice := n.newPDS().createActor("alice")
	sp := createSpace(t, alice, spaceOpts{})

	type m = map[string]any
	record := func(over m) m {
		body := m{"space": sp, "repo": alice.did, "collection": "com.example.note", "record": m{"text": "hi"}}
		for k, v := range over {
			if v == "absent" {
				delete(body, k)
			} else {
				body[k] = v
			}
		}
		return body
	}
	newSpace := func(over m) m {
		body := m{"spaceType": "com.example.group", "policy": m{"$type": policyPersonal}}
		for k, v := range over {
			body[k] = v
		}
		return body
	}
	member := func(k string, v any) m { return newSpace(m{"policy": m{"$type": policyMember, k: v}}) }
	managed := func(app any) m { return newSpace(m{"policy": m{"$type": policyManaged, "managingApp": app}}) }
	write := func(w any) m { return m{"space": sp, "repo": alice.did, "writes": []any{w}} }

	const create, newSpaceNSID, apply = "com.atproto.space.createRecord", "com.atproto.space.createSpace", "com.atproto.space.applyWrites"
	for _, c := range []struct {
		name, nsid string
		body       any
		message    string // of a 400 InvalidRequest; empty if the request is good
	}{
		{"rkey absent", create, record(nil), ""},
		{"rkey empty", create, record(m{"rkey": ""}), `Invalid record key (got "") at $.rkey`},
		{"rkey null", create, record(m{"rkey": nil}), `Expected string value type (got null) at $.rkey`},
		{"validate null", create, record(m{"validate": nil}), `Expected boolean value type (got null) at $.validate`},
		{"record absent", create, record(m{"record": "absent"}), `Missing required key "record" at $`},
		{"record null", create, record(m{"record": nil}), `Expected object value type (got null) at $.record`},
		{"space absent", create, record(m{"space": "absent"}), `Missing required key "space" at $`},
		{"repo is a handle", create, record(m{"repo": "alice.test"}), `Invalid DID (got "alice.test") at $.repo`},
		{"put without rkey", "com.atproto.space.putRecord", record(nil), `Missing required key "rkey" at $`},
		{"write without a type", apply, write(m{"collection": "com.example.note", "value": m{}}), `Expected an object which includes the "$type" property value type (got {"collection": ..., "value": ...}) at $.writes[0]`},
		{"update without rkey", apply, write(m{"$type": apply + "#update", "collection": "com.example.note", "value": m{}}), `Missing required key "rkey" at $.writes[0]`},

		{"skey empty", newSpaceNSID, newSpace(m{"skey": ""}), `Invalid record key (got "") at $.skey`},
		{"skey null", newSpaceNSID, newSpace(m{"skey": nil}), `Expected string value type (got null) at $.skey`},
		{"publicRead null", newSpaceNSID, member("publicRead", nil), `Expected boolean value type (got null) at $.policy.publicRead`},
		{"allowedApps null", newSpaceNSID, member("allowedApps", nil), `Expected array value type (got null) at $.policy.allowedApps`},
		{"allowedApps not a URI", newSpaceNSID, member("allowedApps", []string{"nope"}), `Invalid uri (got "nope") at $.policy.allowedApps[0]`},
		{"managing app at a did:plc", newSpaceNSID, managed("did:plc:aaaaaaaaaaaaaaaaaaaaaaaa#x"), ""},
		{"managing app on localhost", newSpaceNSID, managed("did:web:localhost%3A1#x"), ""},
		{"managing app with another DID method", newSpaceNSID, managed("did:key:zabc#x"), `managingApp must be a did#serviceId reference, got: did:key:zabc#x`},
		{"managing app with a port", newSpaceNSID, managed("did:web:app.test%3A1#x"), `managingApp must be a did#serviceId reference, got: did:web:app.test%3A1#x`},
		{"managing app with a space", newSpaceNSID, managed("did:web:app.test#a b"), `managingApp must be a did#serviceId reference, got: did:web:app.test#a b`},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := alice.post(c.nsid, c.body)
			if c.message == "" {
				mustOK(t, r)
				return
			}
			expectMessage(t, r, http.StatusBadRequest, "InvalidRequest", c.message)
		})
	}

	t.Run("wrong content type", func(t *testing.T) {
		h := alice.auth()
		h["Content-Type"] = "text/plain"
		expectMessage(t, alice.pds.post(create, record(nil), h), 400, "InvalidRequest", "Wrong request encoding (Content-Type): text/plain")
	})
	t.Run("broken JSON", func(t *testing.T) {
		expectErr(t, alice.post(create, []byte(`{"space":`)), 400, "SyntaxError")
	})
	t.Run("body limits", func(t *testing.T) {
		pad := func(n int) []byte { return append([]byte(`{"pad":"`), append(make([]byte, n, n+2), `"}`...)...) }
		expectErr(t, alice.post(newSpaceNSID, pad(150<<10)), 413, "PayloadTooLargeError")
		expectErr(t, alice.post(create, pad(1_000_000)), 413, "PayloadTooLargeError")
		// Who is asking comes first.
		for nsid, name := range map[string]string{newSpaceNSID: "", create: "", lxmNotifyRepoUpdate: "MissingJwt", "com.atproto.space.notifyCredentialsRevoked": "MissingJwt"} {
			expectErr(t, alice.pds.post(nsid, pad(2_000_000), nil), 401, name)
		}
		token, err := mintServiceAuth(alice.key, alice.did, alice.did, lxmNotifyRepoUpdate, time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		expectErr(t, alice.pds.post(lxmNotifyRepoUpdate, pad(150<<10), map[string]string{"Authorization": "Bearer " + token}), 413, "PayloadTooLargeError")
	})
}

func TestSpaceParamsFollowLexicon(t *testing.T) {
	n := newSpaceNet(t)
	alice := n.newPDS().createActor("alice")
	sp := createSpace(t, alice, spaceOpts{})
	mustOK(t, doWrite(alice, sp, writeOpts{}))

	const list = "com.atproto.space.listRecords"
	get := func(nsid, extra string) xres {
		u := "space=" + url.QueryEscape(sp) + "&repo=" + alice.did + extra
		v, err := url.ParseQuery(u)
		if err != nil {
			t.Fatal(err)
		}
		return n.do(http.MethodGet, alice.pds.url, nsid, v, nil, alice.auth())
	}

	// A number is what JavaScript reads as one.
	mustOK(t, get(list, "&limit=010"))

	for _, c := range []struct{ extra, message string }{
		{"&limit=1&limit=2", `Expected integer value type (got [1, 2])`},
		{"&limit=0", `integer too small (minimum 1, got 0)`},
		{"&collection=x", `Invalid NSID (got "x")`},
		{"&excludeValues=yes", `Expected boolean value type (got "yes")`},
	} {
		t.Run(c.extra, func(t *testing.T) {
			r := get(list, c.extra)
			expectMessage(t, r, 400, "InvalidRequest", "Invalid "+list+" params: "+c.message)
		})
	}
	t.Run("space-ref with a fragment", func(t *testing.T) {
		r := alice.get("com.atproto.space.getSpace", map[string]string{"space": sp + "#/x"})
		expectMessage(t, r, 400, "InvalidSpaceUri", "Not a space uri: "+sp+"#/x")
	})
}

// The reference authenticates a request before it reads the body.
func TestSpaceAuthBeforeBody(t *testing.T) {
	n := newNotifNet(t)
	pds := n.pds1
	for _, nsid := range []string{
		"com.atproto.space.notifyRepoUpdate",
		"com.atproto.space.notifyCredentialsRevoked",
		"com.atproto.space.createRecord",
		"com.atproto.space.createSpace",
		"com.atproto.memberspace.putMembers",
	} {
		t.Run(nsid, func(t *testing.T) {
			if r := pds.post(nsid, map[string]any{}, nil); r.status != http.StatusUnauthorized {
				t.Fatalf("no credentials and a bad body: %d %s", r.status, r.raw)
			}
		})
	}
	t.Run("deactivated account", func(t *testing.T) {
		dave := pds.createActor("dave")
		if err := pds.s.db.Exec(t.Context(), "UPDATE repos SET deactivated = ? WHERE did = ?", nil, true, dave.did).Error; err != nil {
			t.Fatal(err)
		}
		for _, nsid := range []string{"createRecord", "putRecord", "deleteRecord", "applyWrites"} {
			expectErr(t, dave.post("com.atproto.space."+nsid, map[string]any{}), 401, "AccountDeactivated")
		}
	})
}

// A registration's token may be empty and its endpoint any URI, though only one
// that answers the confirmation is registered.
func TestSpaceRegistrationInput(t *testing.T) {
	n := newSpaceNet(t)
	pds := n.newPDS()
	alice := pds.createActor("alice")
	sp := createSpace(t, alice, spaceOpts{})
	syncer := newNotifSyncer(n)
	register := func(reg *notifyReg) xres {
		return exchangeWith(t, pds, sp, delegationTokenFor(t, alice, sp), newP256Key(t), "", reg)
	}

	mustOK(t, register(&notifyReg{syncer.url, ""}))
	if regs := notifRegistrations(t, pds, sp); len(regs) != 1 || regs[0].Token != "" {
		t.Fatalf("registrations: %+v", regs)
	}
	for _, endpoint := range []string{"urn:x:y", "mailto:a@b.test"} {
		expectErr(t, register(&notifyReg{endpoint, "t"}), 400, "RegistrationNotConfirmed")
	}
	expectMessage(t, register(&notifyReg{"nope", "t"}), 400, "InvalidRequest", `Invalid uri (got "nope") at $.notify.endpoint`)
}

func TestSpaceMissingScope(t *testing.T) {
	alice := newSpaceNet(t).newPDS().createActor("alice")
	sp := createSpace(t, alice, spaceOpts{})
	r := doWrite(authOAuth(alice, "atproto"), sp, writeOpts{})
	expectErr(t, r, 403, "ScopeMissingError")
	ref := notifMustParseRef(t, sp)
	if want := `Missing required scope "space:com.example.group?authority=` + alice.did + "&skey=" + ref.Skey + `&collection=` + testCollection + `&action=create"`; r.message() != want {
		t.Errorf("message %s, want %s", r.message(), want)
	}
	// This is no reason to sign in again, as a challenge would say.
	if h := r.header.Get("WWW-Authenticate"); h != "" {
		t.Errorf("WWW-Authenticate: %s", h)
	}
}

func TestSpaceImportContentType(t *testing.T) {
	alice := newSpaceNet(t).newPDS().createActor("alice")
	q := "?" + url.Values{"space": {"at:space/" + alice.did + "/com.example.group/a"}}.Encode()
	for _, nsid := range []string{"com.atproto.space.importRepo", "com.atproto.space.importSpaceMeta"} {
		for ct, want := range map[string]string{
			"application/json":         "Wrong request encoding (Content-Type): application/json",
			"application/vnd.ipld.car": "Wrong request encoding (Content-Type): application/vnd.ipld.car",
			"":                         "Request encoding (Content-Type) required but not provided",
		} {
			h := alice.auth()
			h["Content-Type"] = ct
			expectMessage(t, alice.pds.post(nsid+q, []byte("x"), h), 400, "InvalidRequest", want)
		}
	}
}
