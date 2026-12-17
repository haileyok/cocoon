package server

import (
	"context"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/haileyok/cocoon/space"
)

// Ports pds/tests/space/auth.test.ts 'lets an admin read a taken-down repo',
// and pins what else space/util.ts assertSpaceRead and isSpaceUserOrAdmin give
// the admin token, and what they don't.

const spaceAdminPassword = "correct: with a colon"

func basicAuth(username, password string) map[string]string {
	return map[string]string{"Authorization": "Basic " + base64.StdEncoding.EncodeToString([]byte(username+":"+password))}
}

// spaceAdminReads are the methods of authorizationOrSpaceCredential, the only
// space methods that take the admin password.
var spaceAdminReads = []string{
	"com.atproto.space.getRecord",
	"com.atproto.space.listRecords",
	"com.atproto.space.listRepoOps",
	"com.atproto.space.getLatestCommit",
	"com.atproto.space.getRepo",
	"com.atproto.space.listBlobs",
	"com.atproto.space.getBlob",
}

func TestSpaceAdminReads(t *testing.T) {
	p := newSpaceNet(t).newPDS()
	p.s.config.AdminPassword = spaceAdminPassword
	alice, dan := p.createActor("alice"), p.createActor("dan")
	sp := createSpace(t, alice, spaceOpts{members: []*actor{dan}})
	blob, blobCid := spaceBlobsUpload(t, dan, []byte("a private blob"))
	_, looseCid := spaceBlobsUpload(t, dan, []byte("in no space"))
	mustOK(t, dan.post("com.atproto.space.createRecord", map[string]any{"space": sp, "repo": dan.did, "collection": testCollection, "rkey": "admin-read",
		"record": map[string]any{"$type": testCollection, "text": "hi", "image": blob}}))

	admin := basicAuth("admin", spaceAdminPassword)
	params := func(nsid, repo string) map[string]string {
		out := map[string]string{"space": sp, "repo": repo}
		switch nsid {
		case "com.atproto.space.getRecord":
			out["collection"], out["rkey"] = testCollection, "admin-read"
		case "com.atproto.space.getBlob":
			out["cid"] = blobCid
		}
		return out
	}
	// What each method answers to dan himself is what the admin must get.
	want := map[string]string{}
	for _, nsid := range spaceAdminReads {
		want[nsid] = string(mustOK(t, dan.get(nsid, params(nsid, dan.did))).raw)
		if want[nsid] == "" {
			t.Fatalf("%s answered dan with nothing", nsid)
		}
	}

	deactivate := func(on bool) {
		t.Helper()
		if err := p.s.db.Exec(context.Background(), "UPDATE repos SET deactivated = ? WHERE did = ?", nil, on, dan.did).Error; err != nil {
			t.Fatal(err)
		}
	}
	for _, state := range []struct {
		name string
		set  func(on bool)
	}{
		{"active", func(bool) {}},
		{"taken down", func(on bool) { takedown(t, dan, on) }},
		{"deactivated", deactivate},
		{"taken down and deactivated", func(on bool) { takedown(t, dan, on); deactivate(on) }},
	} {
		t.Run("reads the repo of an account that is "+state.name, func(t *testing.T) {
			state.set(true)
			defer state.set(false)
			for _, nsid := range spaceAdminReads {
				r := p.get(nsid, params(nsid, dan.did), admin)
				if r.status != http.StatusOK || string(r.raw) != want[nsid] {
					t.Errorf("%s: %d %.200q\nwant what dan gets: %.200q", nsid, r.status, r.raw, want[nsid])
				}
				if h := r.header; h.Get("Cache-Control") != "private" || !strings.Contains(strings.Join(h.Values("Vary"), ", "), "Authorization") {
					t.Errorf("%s: Cache-Control %q, Vary %q", nsid, h.Get("Cache-Control"), h.Values("Vary"))
				}
			}
		})
	}

	t.Run("refuses anything but the admin's name and password", func(t *testing.T) {
		const b64 = "Basic "
		refused := map[string]map[string]string{
			"a wrong password":         basicAuth("admin", "wrong"),
			"no password":              basicAuth("admin", ""),
			"the password cut short":   basicAuth("admin", strings.TrimSuffix(spaceAdminPassword, "n")),
			"another name":             basicAuth("root", spaceAdminPassword),
			"an account's own name":    basicAuth(dan.did, spaceAdminPassword),
			"the name in capitals":     basicAuth("Admin", spaceAdminPassword),
			"no colon":                 {"Authorization": b64 + base64.StdEncoding.EncodeToString([]byte("admin"))},
			"what is not base64":       {"Authorization": b64 + "!!!"},
			"nothing after the scheme": {"Authorization": b64},
		}
		client := 0
		for name, h := range refused {
			client++ // an address may send only so many wrong passwords
			h["X-Forwarded-For"] = fmt.Sprintf("203.0.113.%d", client)
			for _, nsid := range spaceAdminReads {
				r := p.get(nsid, params(nsid, dan.did), h)
				// net/http trims the header, so this one has no space after the scheme.
				if name == "nothing after the scheme" {
					authExpectMsg(t, r, 400, "InvalidToken", "Malformed authorization header")
					continue
				}
				if r.status != http.StatusUnauthorized || r.errName() != "AuthenticationRequired" || r.message() != "Authentication Required" {
					t.Errorf("%s with %s: %d %s", nsid, name, r.status, r.raw)
				}
			}
		}
	})

	t.Run("refuses everyone if no password is set", func(t *testing.T) {
		p.s.config.AdminPassword = ""
		defer func() { p.s.config.AdminPassword = spaceAdminPassword }()
		for _, nsid := range spaceAdminReads {
			expectErr(t, p.get(nsid, params(nsid, dan.did), basicAuth("admin", "")), 401, "AuthenticationRequired")
		}
	})

	t.Run("finds no more than is there", func(t *testing.T) {
		const nobody = "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa"
		for _, nsid := range spaceAdminReads {
			authExpectMsg(t, p.get(nsid, params(nsid, nobody), admin), 400, "RepoNotFound", "Could not find repo for DID: "+nobody)
		}
		// alice hosts the space but has written nothing to it.
		for _, nsid := range []string{"getRepo", "getLatestCommit", "listRepoOps"} {
			authExpectMsg(t, p.get("com.atproto.space."+nsid, params("", alice.did), admin), 400, "RepoNotFound", "Could not find repo for space: "+sp)
		}
		with := func(nsid, k, v string) xres {
			q := params(nsid, dan.did)
			q[k] = v
			return p.get(nsid, q, admin)
		}
		expectErr(t, with("com.atproto.space.getRecord", "rkey", "none"), 400, "RecordNotFound")
		// Uploaded, but no record in the space names it.
		expectErr(t, with("com.atproto.space.getBlob", "cid", looseCid), 400, "BlobNotFound")
	})

	// Only a syncer must ask for a MAC. The admin gets one if it does.
	t.Run("sends a MAC only if asked to", func(t *testing.T) {
		for nsid, profile := range macProfiles {
			covered := space.HeaderCommit
			if profile == space.RecordMacProfile {
				covered = space.HeaderRecord
			}
			if got := mustOK(t, p.get(nsid, params(nsid, dan.did), admin)).header.Get(covered); got != "" {
				t.Errorf("%s sent a MAC unasked: %s", nsid, got)
			}
			enc, err := space.Encapsulate(dan.kem.PublicKey().DIDKey())
			if err != nil {
				t.Fatal(err)
			}
			h := basicAuth("admin", spaceAdminPassword)
			h["Accept-Signature"] = space.FormatMacRequest(profile, enc.KeyShare)
			if got := mustOK(t, p.get(nsid, params(nsid, dan.did), h)).header; got.Get(covered) == "" || got.Get("Signature") == "" {
				t.Errorf("%s sent no MAC: %v", nsid, got)
			}
		}
	})
}

// The admin password opens those seven methods and nothing else: no write, and
// no read of what an account manages. Every space route that is registered is
// tried, so a new one can't accept it unnoticed.
func TestSpaceAdminPasswordElsewhere(t *testing.T) {
	p := newSpaceNet(t).newPDS()
	p.s.config.AdminPassword = spaceAdminPassword
	alice := p.createActor("alice")
	sp := createSpace(t, alice, spaceOpts{})
	mustOK(t, doWrite(alice, sp, writeOpts{rkey: "one"}))
	before := string(mustOK(t, alice.get("com.atproto.space.getRepo", map[string]string{"space": sp, "repo": alice.did})).raw)

	// These don't look for a session, so they word it their own way.
	other := map[string]string{
		"com.atproto.space.listWriters":              "MissingJwt",
		"com.atproto.space.notifyRepoUpdate":         "MissingJwt",
		"com.atproto.space.notifyCredentialsRevoked": "MissingJwt",
	}
	tried := 0
	for _, route := range p.s.echo.Routes() {
		nsid, ok := strings.CutPrefix(route.Path, "/xrpc/")
		if !ok || (route.Method != http.MethodGet && route.Method != http.MethodPost) || slices.Contains(spaceAdminReads, nsid) ||
			!(strings.HasPrefix(nsid, "com.atproto.space.") || strings.HasPrefix(nsid, "com.atproto.memberspace.") || strings.HasPrefix(nsid, "com.atproto.managedspace.")) {
			continue
		}
		if nsid == "com.atproto.space.authorizeSpaceSync" {
			continue // takes no credentials in the header, and ignores any
		}
		tried++
		var r xres
		if route.Method == http.MethodGet {
			q := url.Values{"space": {sp}}
			if nsid == "com.atproto.space.listSpaces" {
				q = nil
			}
			r = p.net.do(http.MethodGet, p.url, nsid, q, nil, basicAuth("admin", spaceAdminPassword))
		} else {
			r = p.post(nsid, map[string]any{"space": sp, "repo": alice.did}, basicAuth("admin", spaceAdminPassword))
		}
		if name := other[nsid]; name != "" {
			expectErr(t, r, 401, name)
			continue
		}
		authExpectMsg(t, r, 400, "InvalidToken", "Unexpected authorization type")
	}
	if tried < 20 {
		t.Errorf("only %d space methods tried", tried)
	}
	if after := string(mustOK(t, alice.get("com.atproto.space.getRepo", map[string]string{"space": sp, "repo": alice.did})).raw); after != before {
		t.Error("the repo changed")
	}
}
