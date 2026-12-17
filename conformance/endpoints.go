package main

const (
	post      = "app.bsky.feed.post"
	oldTime   = "2026-01-01T00:00:00.000Z"
	spaceType = "com.example.spaceType"
	note      = "com.example.note"
)

// rec is a post whose CID depends only on its text.
func rec(text string) map[string]any {
	return map[string]any{"$type": post, "text": text, "createdAt": oldTime}
}

// seedRepo gives alice a few records at fixed keys, so that both servers'
// trees have the same shape, and a blob.
func seedRepo(r *Run) {
	r.save(r.quiet("seed: blob", Req{NSID: "com.atproto.repo.uploadBlob", Auth: "alice", Bytes: png, CT: "image/png"}), "blob", "body.blob.ref.$link")
	withBlob := rec("with a blob")
	withBlob["embed"] = map[string]any{"$type": "app.bsky.embed.images", "images": []any{map[string]any{"alt": "", "image": map[string]any{
		"$type": "blob", "ref": map[string]any{"$link": "${blob}"}, "mimeType": "image/png", "size": len(png)}}}}
	writes := []any{create(post, "3kaaaaaaaaa2a", withBlob)}
	for _, k := range []string{"3kaaaaaaaaa2b", "3kaaaaaaaaa2c", "3kaaaaaaaaa2d", "3kaaaaaaaaa2e"} {
		writes = append(writes, create(post, k, rec("post "+k)))
	}
	resp := r.quiet("seed: records", Req{NSID: "com.atproto.repo.applyWrites", Auth: "alice", JSON: map[string]any{"repo": "${alice.did}", "writes": writes}})
	r.save(resp, "commit", "body.commit.cid")
	r.save(resp, "rev", "body.commit.rev")
	r.save(resp, "cid", "body.results.1.cid")
}

func create(collection, rkey string, value any) map[string]any {
	w := map[string]any{"$type": "com.atproto.repo.applyWrites#create", "collection": collection, "value": value}
	if rkey != "" {
		w["rkey"] = rkey
	}
	return w
}

// png is a valid 1x1 image.
var png = []byte("\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01\x08\x06\x00\x00\x00\x1f\x15\xc4\x89\x00\x00\x00\rIDATx\x9cc\xf8\xcf\xc0\xf0\x1f\x00\x05\x00\x01\xff\x89\x99=\x1d\x00\x00\x00\x00IEND\xaeB`\x82")

// seedSpace gives alice a space that bob may write to, with one record of
// hers in it.
func seedSpace(r *Run) {
	r.save(r.quiet("seed: space", Req{NSID: "com.atproto.space.createSpace", Auth: "alice", JSON: map[string]any{
		"spaceType": spaceType, "skey": "main", "policy": map[string]any{"$type": "com.atproto.memberspace.policy"}}}), "space", "body.space")
	r.quiet("seed: member", Req{NSID: "com.atproto.memberspace.putMembers", Auth: "alice", JSON: map[string]any{
		"space": "${space}", "members": []any{map[string]any{"did": "${bob.did}", "read": true, "write": true}}}})
	r.save(r.quiet("seed: space record", Req{NSID: "com.atproto.space.createRecord", Auth: "alice", JSON: map[string]any{
		"space": "${space}", "repo": "${alice.did}", "collection": note, "rkey": "one", "record": map[string]any{"$type": note, "text": "hi"}}}), "spaceCid", "body.cid")
	r.save(r.quiet("seed: delegation", Req{NSID: "com.atproto.space.getDelegationToken", Auth: "bob", Query: "space=${space}"}), "delegation", "body.token")
}

func jsonBody(kv ...any) map[string]any {
	m := map[string]any{}
	for i := 0; i < len(kv); i += 2 {
		m[kv[i].(string)] = kv[i+1]
	}
	return m
}

func query(kv ...string) map[string]string {
	m := map[string]string{}
	for i := 0; i < len(kv); i += 2 {
		m[kv[i]] = kv[i+1]
	}
	return m
}

func endpoints() []endpoint {
	server, repo, sync, identity, admin, space := "com.atproto.server.", "com.atproto.repo.", "com.atproto.sync.", "com.atproto.identity.", "com.atproto.admin.", "com.atproto.space."
	alice, space1 := "${alice.did}", "${space}"
	return []endpoint{
		{nsid: identity + "resolveHandle", query: query("handle", "${alice.handle}")},
		{nsid: server + "describeServer"},
		{nsid: repo + "describeRepo", query: query("repo", alice), setup: seedRepo},
		{nsid: repo + "listRecords", query: query("repo", alice, "collection", post), setup: seedRepo},
		{nsid: repo + "getRecord", query: query("repo", alice, "collection", post, "rkey", "3kaaaaaaaaa2b"), setup: seedRepo},
		{nsid: sync + "listRepos", others: "repos"},
		{nsid: sync + "getRecord", query: query("did", alice, "collection", post, "rkey", "3kaaaaaaaaa2b"), setup: seedRepo},
		{nsid: sync + "getBlocks", query: query("did", alice, "cids", "${cid}"), setup: seedRepo},
		{nsid: sync + "getLatestCommit", query: query("did", alice), setup: seedRepo},
		{nsid: sync + "getRepoStatus", query: query("did", alice), setup: seedRepo},
		{nsid: sync + "getRepo", query: query("did", alice), setup: seedRepo},
		{nsid: sync + "listBlobs", query: query("did", alice), setup: seedRepo},
		{nsid: sync + "getBlob", query: query("did", alice, "cid", "${blob}"), setup: seedRepo},

		{nsid: server + "getSession", auth: "user"},
		{nsid: server + "refreshSession", auth: "refresh", each: true},
		{nsid: server + "deleteSession", auth: "refresh", each: true},
		{nsid: server + "createSession", body: jsonBody("identifier", "${alice.handle}", "password", "${alice.password}"), each: true},
		{nsid: server + "createAccount", each: true, body: jsonBody("handle", "new-${alice.handle}", "email", "new-${alice.email}", "password", "hunter22222"), setup: func(*Run) {}},
		{nsid: server + "reserveSigningKey", body: jsonBody()},
		{nsid: server + "reserveKemKey", body: jsonBody()},
		{nsid: server + "getServiceAuth", auth: "user", query: query("aud", "did:web:appview.zz", "lxm", "app.bsky.feed.getTimeline")},
		{nsid: server + "checkAccountStatus", auth: "user", setup: seedRepo},
		{nsid: server + "activateAccount", auth: "user"},
		{nsid: server + "deactivateAccount", auth: "user", body: jsonBody(), each: true},
		{nsid: server + "requestEmailConfirmation", auth: "user", each: true},
		{nsid: server + "confirmEmail", auth: "user", each: true, errorOnly: "needs a mailed token", body: jsonBody("email", "${alice.email}", "token", "AAAAA-AAAAA")},
		{nsid: server + "requestEmailUpdate", auth: "user", each: true},
		{nsid: server + "updateEmail", auth: "user", each: true, body: jsonBody("email", "upd-${alice.email}")},
		{nsid: server + "requestPasswordReset", each: true, body: jsonBody("email", "${alice.email}")},
		{nsid: server + "resetPassword", each: true, errorOnly: "needs a mailed token", body: jsonBody("token", "AAAAA-AAAAA", "password", "hunter33333")},
		{nsid: server + "requestAccountDelete", auth: "user", each: true},
		{nsid: server + "deleteAccount", each: true, errorOnly: "needs a mailed token", body: jsonBody("did", alice, "password", "${alice.password}", "token", "AAAAA-AAAAA")},
		{nsid: server + "createInviteCode", auth: "admin", body: jsonBody("useCount", 1)},
		{nsid: server + "createInviteCodes", auth: "admin", body: jsonBody("codeCount", 2, "useCount", 1)},

		{nsid: identity + "getRecommendedDidCredentials", auth: "user"},
		{nsid: identity + "updateHandle", auth: "user", each: true, body: jsonBody("handle", "upd-${alice.handle}")},
		{nsid: identity + "requestPlcOperationSignature", auth: "user", each: true},
		{nsid: identity + "signPlcOperation", auth: "user", each: true, errorOnly: "needs a mailed token", body: jsonBody("token", "AAAAA-AAAAA")},
		{nsid: identity + "submitPlcOperation", auth: "user", each: true, errorOnly: "needs a signed operation", body: jsonBody("operation", jsonBody("type", "plc_operation"))},

		{nsid: repo + "listMissingBlobs", auth: "user"},
		{nsid: repo + "createRecord", auth: "user", body: jsonBody("repo", alice, "collection", post, "record", rec("x"))},
		{nsid: repo + "putRecord", auth: "user", body: jsonBody("repo", alice, "collection", post, "rkey", "3kaaaaaaaaa2b", "record", rec("put")), setup: seedRepo},
		{nsid: repo + "deleteRecord", auth: "user", body: jsonBody("repo", alice, "collection", post, "rkey", "3kaaaaaaaaa2b"), setup: seedRepo},
		{nsid: repo + "applyWrites", auth: "user", body: jsonBody("repo", alice, "writes", []any{create(post, "", rec("w"))})},
		{nsid: repo + "uploadBlob", auth: "user", raw: func(*Run) ([]byte, string) { return png, "image/png" }},
		{nsid: repo + "importRepo", auth: "user", errorOnly: "needs a CAR of the account's repo", raw: func(*Run) ([]byte, string) { return []byte("not a car"), "application/vnd.ipld.car" }},

		{nsid: "app.bsky.actor.getPreferences", auth: "user"},
		{nsid: "app.bsky.actor.putPreferences", auth: "user", body: jsonBody("preferences", []any{jsonBody("$type", "app.bsky.actor.defs#adultContentPref", "enabled", true)})},

		{nsid: admin + "getSubjectStatus", auth: "admin", query: query("did", alice)},
		{nsid: admin + "updateSubjectStatus", auth: "admin", each: true, body: takedown(alice, true)},

		{nsid: space + "createSpace", auth: "user", body: jsonBody("spaceType", spaceType, "policy", jsonBody("$type", "com.atproto.memberspace.policy"))},
		{nsid: space + "updateSpace", auth: "user", setup: seedSpace, body: jsonBody("space", space1, "policy", jsonBody("$type", "com.atproto.memberspace.policy", "publicRead", true))},
		{nsid: space + "deleteSpace", auth: "user", each: true, setup: seedSpace, body: jsonBody("space", space1)},
		{nsid: space + "getSpace", auth: "user", setup: seedSpace, query: query("space", space1)},
		{nsid: space + "listSpaces", auth: "user", setup: seedSpace},
		{nsid: space + "createRecord", auth: "user", setup: seedSpace, body: jsonBody("space", space1, "repo", alice, "collection", note, "record", jsonBody("$type", note, "text", "x"))},
		{nsid: space + "putRecord", auth: "user", setup: seedSpace, body: jsonBody("space", space1, "repo", alice, "collection", note, "rkey", "one", "record", jsonBody("$type", note, "text", "y"))},
		{nsid: space + "deleteRecord", auth: "user", setup: seedSpace, body: jsonBody("space", space1, "repo", alice, "collection", note, "rkey", "one")},
		{nsid: space + "applyWrites", auth: "user", setup: seedSpace, body: jsonBody("space", space1, "repo", alice, "writes", []any{jsonBody("$type", "com.atproto.space.applyWrites#create", "collection", note, "value", jsonBody("$type", note))})},
		{nsid: space + "clearRecords", auth: "user", setup: seedSpace, body: jsonBody("space", space1, "repo", alice)},
		{nsid: space + "removeWriter", auth: "user", setup: seedSpace, body: jsonBody("space", space1, "repo", "${bob.did}")},
		{nsid: space + "getRecord", auth: "user", setup: seedSpace, query: query("space", space1, "repo", alice, "collection", note, "rkey", "one")},
		{nsid: space + "listRecords", auth: "user", setup: seedSpace, query: query("space", space1, "repo", alice)},
		{nsid: space + "listRepoOps", auth: "user", setup: seedSpace, query: query("space", space1, "repo", alice)},
		{nsid: space + "getLatestCommit", auth: "user", setup: seedSpace, query: query("space", space1, "repo", alice)},
		{nsid: space + "getRepo", auth: "user", setup: seedSpace, query: query("space", space1, "repo", alice)},
		{nsid: space + "listBlobs", auth: "user", setup: seedSpace, query: query("space", space1, "repo", alice)},
		{nsid: space + "getBlob", auth: "user", setup: seedSpace, errorOnly: "the space holds no blob", query: query("space", space1, "repo", alice, "cid", "${spaceCid}")},
		{nsid: space + "getDelegationToken", auth: "user", setup: seedSpace, query: query("space", space1)},
		{nsid: space + "exportSpaceMeta", auth: "user", setup: seedSpace, query: query("space", space1)},
		{nsid: space + "listWriters", auth: "user", setup: seedSpace, errorOnly: "needs a space credential", query: query("space", space1)},
		{nsid: space + "authorizeSpaceSync", setup: seedSpace, body: jsonBody("space", space1, "credentialKey", "${credentialKey}", "delegationToken", "${delegation}")},
		{nsid: space + "notifyCredentialsRevoked", setup: seedSpace, errorOnly: "needs service auth", body: jsonBody("space", space1, "credentials", []any{})},
		{nsid: space + "notifyRepoUpdate", setup: seedSpace, errorOnly: "needs service auth", body: jsonBody("space", space1, "repo", alice, "repoRev", "3kaaaaaaaaa2b", "data", jsonBody("$bytes", "AAAA"))},
		{nsid: space + "importSpaceMeta", auth: "user", errorOnly: "needs an archive", raw: func(*Run) ([]byte, string) { return []byte("junk"), "application/vnd.dasl.star" }},
		{nsid: space + "importRepo", auth: "user", errorOnly: "needs an archive", raw: func(*Run) ([]byte, string) { return []byte("junk"), "application/vnd.dasl.star" }},
		{nsid: "com.atproto.memberspace.putMembers", auth: "user", setup: seedSpace, body: jsonBody("space", space1, "members", []any{jsonBody("did", "${bob.did}", "read", true, "write", false)})},
		{nsid: "com.atproto.memberspace.removeMembers", auth: "user", setup: seedSpace, body: jsonBody("space", space1, "dids", []any{"${bob.did}"})},
		{nsid: "com.atproto.memberspace.listMembers", auth: "user", setup: seedSpace, query: query("space", space1)},
	}
}

func registerAll() {
	registerSequences()
	for _, e := range endpoints() {
		name := e.nsid
		add := register
		if e.others != "" {
			add = registerSolo // so that the number of accounts holds still
		}
		add("params/"+name, e.params)
		add("auth/"+name, e.auths)
		add("transport/"+name, e.transport)
		if e.auth != "admin" {
			add("status/"+name, e.statuses)
		}
	}
}
