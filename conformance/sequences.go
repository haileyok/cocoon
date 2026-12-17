package main

import (
	"fmt"
	"strings"
)

const (
	nsServer   = "com.atproto.server."
	nsRepo     = "com.atproto.repo."
	nsSync     = "com.atproto.sync."
	nsIdentity = "com.atproto.identity."
	nsAdmin    = "com.atproto.admin."
	nsSpace    = "com.atproto.space."
	profile    = "app.bsky.actor.profile"
)

func registerSequences() {
	register("repo/writes", repoWrites)
	register("repo/swaps", repoSwaps)
	register("repo/validation", repoValidation)
	register("repo/apply writes", repoApplyWrites)
	register("repo/reads", repoReads)
	register("repo/listing", repoListing)
	register("sync/archive", syncArchive)
	register("blobs", blobs)
	register("server/sessions", sessions)
	register("server/signup", signup)
	register("server/email", emailFlows)
	register("server/password reset", passwordReset)
	register("server/lifecycle", lifecycle)
	register("identity/handles", handles)
	register("identity/plc", plcOps)
	register("identity/drift", identityDrift)
	register("admin/subjects", adminSubjects)
	registerSolo("sync/list repos", listRepos)
	registerSolo("sync/subscribe", subscribe)
	registerSolo("http/routes", httpRoutes)
	registerSolo("proxy", proxying)
	register("oauth", oauth)
	register("spaces", spaces)
	registerSolo("migration", migration)
}

func write(auth, method string, kv ...any) Req {
	return Req{NSID: nsRepo + method, Auth: auth, JSON: jsonBody(append([]any{"repo", "${alice.did}"}, kv...)...), Want: -1}
}

func repoWrites(r *Run) {
	r.Account("alice")
	r.Account("bob")
	r.Events("signup")
	ok := func(step string, q Req) *Result { q.Want = 200; return r.Do(step, q) }
	ok("create with an rkey", write("alice", "createRecord", "collection", post, "rkey", "3kaaaaaaaaa2b", "record", rec("one"))).Same("body.cid").Save("one", "body.cid")
	r.Events("create with an rkey")
	r.Do("create at a taken rkey", write("alice", "createRecord", "collection", post, "rkey", "3kaaaaaaaaa2b", "record", rec("other")))
	ok("put the same content", write("alice", "putRecord", "collection", post, "rkey", "3kaaaaaaaaa2b", "record", rec("one")))
	ok("put new content", write("alice", "putRecord", "collection", post, "rkey", "3kaaaaaaaaa2b", "record", rec("changed"))).Same("body.cid")
	ok("put a new record", write("alice", "putRecord", "collection", profile, "rkey", "self", "record", jsonBody("$type", profile, "displayName", "Alice"))).Same("body.cid")
	r.Events("puts")
	ok("delete", write("alice", "deleteRecord", "collection", post, "rkey", "3kaaaaaaaaa2b"))
	ok("delete it again", write("alice", "deleteRecord", "collection", post, "rkey", "3kaaaaaaaaa2b"))
	r.Events("deletes")
	ok("create without an rkey", write("alice", "createRecord", "collection", post, "record", rec("two"))).Same("body.cid").Save("two", "body.uri")
	ok("get it back", Req{NSID: nsRepo + "getRecord", Query: "repo=${alice.did}&collection=" + post + "&rkey=${two.rkey}"})
	ok("repo given as a handle", Req{NSID: nsRepo + "createRecord", Auth: "alice", JSON: jsonBody("repo", "${alice.handle}", "collection", post, "record", rec("by handle"))}).Same("body.cid")
	r.Do("another account's repo", Req{NSID: nsRepo + "createRecord", Auth: "alice", Want: -1, JSON: jsonBody("repo", "${bob.did}", "collection", post, "record", rec("x"))})
	r.Do("another account's repo by handle", Req{NSID: nsRepo + "createRecord", Auth: "alice", Want: -1, JSON: jsonBody("repo", "${bob.handle}", "collection", post, "record", rec("x"))})
	r.Do("a repo that doesn't exist", Req{NSID: nsRepo + "createRecord", Auth: "alice", Want: -1, JSON: jsonBody("repo", "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa", "collection", post, "record", rec("x"))})
	r.Do("repo handle in another case", Req{NSID: nsRepo + "createRecord", Auth: "alice", Want: -1, JSON: jsonBody("repo", "${alice.Handle}", "collection", post, "record", rec("x"))})
}

func repoSwaps(r *Run) {
	r.Account("alice")
	seedRepo(r)
	r.Events("seed")
	const unknown = "bafyreidfayvfuwqa7qlnopdjiqrxzs6blmoeu4rujcjtnci5beludirz2a"
	at := []any{"collection", post, "rkey", "3kaaaaaaaaa2b"}
	do := func(step, method string, kv ...any) *Result {
		return r.Do(step, write("alice", method, append(append([]any{}, at...), kv...)...))
	}
	latest := func() {
		r.save(r.quiet("latest commit", Req{NSID: nsSync + "getLatestCommit", Query: "did=${alice.did}"}), "commit", "body.cid")
		r.save(r.quiet("current record", Req{NSID: nsRepo + "getRecord", Query: "repo=${alice.did}&collection=" + post + "&rkey=3kaaaaaaaaa2b"}), "cid", "body.cid")
	}
	do("put, wrong swapRecord", "putRecord", "record", rec("a"), "swapRecord", unknown)
	do("put, null swapRecord on an existing record", "putRecord", "record", rec("a"), "swapRecord", nil)
	do("put, wrong swapCommit", "putRecord", "record", rec("a"), "swapCommit", unknown)
	do("put, null swapCommit", "putRecord", "record", rec("n"), "swapCommit", nil)
	latest()
	do("put, right swapRecord", "putRecord", "record", rec("b"), "swapRecord", "${cid}")
	latest()
	do("put, right swapCommit", "putRecord", "record", rec("c"), "swapCommit", "${commit}")
	latest()
	do("put, both right", "putRecord", "record", rec("d"), "swapCommit", "${commit}", "swapRecord", "${cid}")
	latest()
	do("put, same content, wrong swapRecord", "putRecord", "record", rec("d"), "swapRecord", unknown)
	r.Do("put a new record, null swapRecord", write("alice", "putRecord", "collection", post, "rkey", "3kbbbbbbbbb2b", "record", rec("new"), "swapRecord", nil))
	r.Do("put a new record, some swapRecord", write("alice", "putRecord", "collection", post, "rkey", "3kbbbbbbbbb2c", "record", rec("new"), "swapRecord", unknown))
	r.Do("create, wrong swapCommit", write("alice", "createRecord", "collection", post, "record", rec("e"), "swapCommit", unknown))
	latest()
	r.Do("create, right swapCommit", write("alice", "createRecord", "collection", post, "rkey", r.key(), "record", rec("e"), "swapCommit", "${commit}"))
	do("delete, wrong swapRecord", "deleteRecord", "swapRecord", unknown)
	do("delete, wrong swapCommit", "deleteRecord", "swapCommit", unknown)
	latest()
	do("delete, right swapRecord", "deleteRecord", "swapRecord", "${cid}")
	do("delete a missing record, some swapRecord", "deleteRecord", "swapRecord", "${cid}")
	r.Do("applyWrites, wrong swapCommit", write("alice", "applyWrites", "writes", []any{create(post, "", rec("f"))}, "swapCommit", unknown))
	r.save(r.quiet("latest commit", Req{NSID: nsSync + "getLatestCommit", Query: "did=${alice.did}"}), "commit", "body.cid")
	r.Do("applyWrites, right swapCommit", write("alice", "applyWrites", "writes", []any{create(post, "", rec("f"))}, "swapCommit", "${commit}"))
	r.Events("swaps")
}

func repoValidation(r *Run) {
	r.Account("alice")
	r.save(r.quiet("blob", Req{NSID: nsRepo + "uploadBlob", Auth: "alice", Bytes: png, CT: "image/png"}), "blob", "body.blob.ref.$link")
	blobRef := func(mime string, size any) map[string]any {
		return jsonBody("$type", "blob", "ref", jsonBody("$link", "${blob}"), "mimeType", mime, "size", size)
	}
	image := func(blob any) map[string]any {
		p := rec("image")
		p["embed"] = jsonBody("$type", "app.bsky.embed.images", "images", []any{jsonBody("alt", "", "image", blob)})
		return p
	}
	with := func(m map[string]any, kv ...any) map[string]any {
		for i := 0; i < len(kv); i += 2 {
			if kv[i+1] == (omit{}) {
				delete(m, kv[i].(string))
			} else {
				m[kv[i].(string)] = kv[i+1]
			}
		}
		return m
	}
	cases := []struct {
		desc       string
		collection string
		rkey       string
		record     any
	}{
		{"valid post", post, "", rec("x")},
		{"no $type", post, "", with(rec("x"), "$type", omit{})},
		{"another $type", post, "", with(rec("x"), "$type", "app.bsky.feed.like")},
		{"null $type", post, "", with(rec("x"), "$type", nil)},
		{"empty $type", post, "", with(rec("x"), "$type", "")},
		{"missing required field", post, "", with(rec("x"), "createdAt", omit{})},
		{"wrong field type", post, "", with(rec("x"), "text", 5)},
		{"null optional field", post, "", with(rec("x"), "langs", nil)},
		{"unknown extra field", post, "", with(rec("x"), "extra", jsonBody("a", []any{1, "b", nil, true}))},
		{"text over 300 graphemes", post, "", rec(strings.Repeat("a", 301))},
		{"text over 3000 bytes", post, "", rec(strings.Repeat("\u00e9", 1501))},
		{"300 multi-byte graphemes", post, "", rec(strings.Repeat("\U0001f98b", 300))},
		{"bad datetime", post, "", with(rec("x"), "createdAt", "yesterday")},
		{"datetime without zone", post, "", with(rec("x"), "createdAt", "2026-01-01T00:00:00")},
		{"bad language", post, "", with(rec("x"), "langs", []any{"!!"})},
		{"too many languages", post, "", with(rec("x"), "langs", []any{"en", "fr", "de", "es"})},
		{"rkey is not a tid", post, "not-a-tid", rec("x")},
		{"rkey with a bad character", post, "a b", rec("x")},
		{"rkey dot dot", post, "..", rec("x")},
		{"profile at self", profile, "self", jsonBody("$type", profile)},
		{"profile elsewhere", profile, "other", jsonBody("$type", profile)},
		{"profile without an rkey", profile, "none", jsonBody("$type", profile)},
		{"unknown lexicon", note, "", jsonBody("$type", note, "x", 1)},
		{"unknown lexicon without $type", note, "", jsonBody("x", 1)},
		{"record is a string", post, "", "text"},
		{"record is an array", post, "", []any{1}},
		{"float", note, "", jsonBody("$type", note, "x", 1.5)},
		{"large float without a fraction", note, "", jsonBody("$type", note, "x", jsonNumber("1e3"))},
		{"one point zero", note, "", jsonBody("$type", note, "x", jsonNumber("1.0"))},
		{"largest safe integer", note, "", jsonBody("$type", note, "x", jsonNumber("9007199254740991"))},
		{"integer above 2^53", note, "", jsonBody("$type", note, "x", jsonNumber("9007199254740993"))},
		{"link object", note, "", jsonBody("$type", note, "x", jsonBody("$link", "${blob}"))},
		{"malformed link", note, "", jsonBody("$type", note, "x", jsonBody("$link", "nope"))},
		{"link with another key", note, "", jsonBody("$type", note, "x", jsonBody("$link", "${blob}", "y", 1))},
		{"bytes object", note, "", jsonBody("$type", note, "x", jsonBody("$bytes", "AQID"))},
		{"bytes with padding", note, "", jsonBody("$type", note, "x", jsonBody("$bytes", "AQI="))},
		{"malformed bytes", note, "", jsonBody("$type", note, "x", jsonBody("$bytes", "***"))},
		{"nested unknown $type", note, "", jsonBody("$type", note, "x", jsonBody("$type", 5))},
		{"lone surrogate", note, "", jsonBody("$type", note, "x", "PLAIN")},
		{"image", post, "", image(blobRef("image/png", len(png)))},
		{"image with the wrong type", post, "", image(blobRef("image/jpeg", len(png)))},
		{"image with a type not accepted", post, "", image(blobRef("text/plain", len(png)))},
		{"image with the wrong size", post, "", image(blobRef("image/png", 999))},
		{"image over maxSize", post, "", image(blobRef("image/png", 50<<20))},
		{"image never uploaded", post, "", image(jsonBody("$type", "blob", "ref", jsonBody("$link", "bafkreigh2akiscaildcqabsyg3dfr6chu3fgpregiymsck7e7aqa4s52zy"), "mimeType", "image/png", "size", 10))},
		{"valid post without an rkey", post, "none", rec("x")},
		{"legacy blob ref", post, "", image(jsonBody("cid", "${blob}", "mimeType", "image/png"))},
	}
	for _, c := range cases {
		for _, v := range []any{omit{}, true, false} {
			kv := []any{"collection", c.collection, "record", c.record}
			if c.rkey != "none" {
				k := c.rkey
				if k == "" {
					k = r.key()
				}
				kv = append(kv, "rkey", k)
			}
			name := c.desc
			if v != (omit{}) {
				kv = append(kv, "validate", v)
				name += fmt.Sprintf(", validate %v", v)
			}
			q := write("alice", "createRecord", kv...)
			if c.desc == "lone surrogate" {
				b, _ := marshal(q.JSON)
				q.JSON, q.Body = nil, strings.Replace(string(b), "PLAIN", `\ud83d`, 1)
			}
			r.Do(name, q).Same("body.cid")
			r.quiet("clear profile", Req{NSID: nsRepo + "deleteRecord", Auth: "alice", JSON: jsonBody("repo", "${alice.did}", "collection", profile, "rkey", "self")})
		}
	}
	r.Events("accepted records")
}

func repoApplyWrites(r *Run) {
	r.Account("alice")
	seedRepo(r)
	r.Events("seed")
	update := func(rkey string, v any) any {
		return jsonBody("$type", nsRepo+"applyWrites#update", "collection", post, "rkey", rkey, "value", v)
	}
	del := func(rkey string) any {
		return jsonBody("$type", nsRepo+"applyWrites#delete", "collection", post, "rkey", rkey)
	}
	do := func(step string, writes ...any) *Result {
		return r.Do(step, write("alice", "applyWrites", "writes", writes))
	}
	do("create, update and delete", create(post, "3kcccccccccc2", rec("c")), update("3kaaaaaaaaa2b", rec("u")), del("3kaaaaaaaaa2c"))
	r.Events("create, update and delete")
	do("create and update one record", create(post, "3kcccccccccd2", rec("c")), update("3kcccccccccd2", rec("c2")))
	do("create and delete one record", create(post, "3kcccccccccf2", rec("c")), del("3kcccccccccf2"))
	do("update one record twice", update("3kaaaaaaaaa2b", rec("u2")), update("3kaaaaaaaaa2b", rec("u3")))
	do("update without a change", update("3kaaaaaaaaa2b", rec("u3")))
	r.Events("several writes to one record")
	do("delete then create", del("3kaaaaaaaaa2d"), create(post, "3kaaaaaaaaa2d", rec("again")))
	r.Events("delete then create")
	do("no writes")
	r.NoEvents("no writes")
	do("create at a taken rkey", create(post, "3kaaaaaaaaa2b", rec("x")))
	do("create twice at one rkey", create(post, "3kdddddddddd2", rec("x")), create(post, "3kdddddddddd2", rec("y")))
	do("update a missing record", update("3kzzzzzzzzzz2", rec("x")))
	do("one bad write of two", create(post, "", rec("x")), create(post, "", jsonBody("$type", post)))
	do("create without a value", jsonBody("$type", nsRepo+"applyWrites#create", "collection", post))
	do("write without a $type", jsonBody("collection", post, "value", rec("x")))
	do("write with an unknown $type", jsonBody("$type", nsRepo+"applyWrites#nope", "collection", post))
	do("update without an rkey", jsonBody("$type", nsRepo+"applyWrites#update", "collection", post, "value", rec("x")))
	do("bad collection", create("nope", "", rec("x")))
	do("unknown lexicon", create(note, "", jsonBody("$type", note)))
	for _, n := range []int{200, 201} {
		ws := []any{}
		for i := range n {
			ws = append(ws, create(note, fmt.Sprintf("n%d-%d", n, i), jsonBody("$type", note, "n", i)))
		}
		do(fmt.Sprintf("%d writes", n), ws...)
	}
	for _, v := range []bool{true, false} {
		r.Do(fmt.Sprintf("unknown lexicon, validate %v", v), write("alice", "applyWrites", "validate", v, "writes", []any{create(note, "", jsonBody("$type", note))}))
		r.Do(fmt.Sprintf("invalid record, validate %v", v), write("alice", "applyWrites", "validate", v, "writes", []any{create(post, "", jsonBody("$type", post))}))
	}
	r.Events("the rest")
	do("delete a missing record", del("3kzzzzzzzzzz2"))
	r.NoEvents("after deleting a missing record")
}

func repoReads(r *Run) {
	r.Account("alice")
	r.Account("bob")
	seedRepo(r)
	q := "repo=${alice.did}&collection=" + post + "&rkey="
	get := func(step, query string) { r.Do(step, Req{NSID: nsRepo + "getRecord", Query: query, Want: -1}) }
	get("by did", q+"3kaaaaaaaaa2b")
	get("by handle", "repo=${alice.handle}&collection="+post+"&rkey=3kaaaaaaaaa2b")
	get("by handle in upper case", "repo=${alice.Handle}&collection="+post+"&rkey=3kaaaaaaaaa2b")
	get("with the right cid", q+"3kaaaaaaaaa2b&cid=${cid}")
	get("with another cid", q+"3kaaaaaaaaa2b&cid=bafyreidfayvfuwqa7qlnopdjiqrxzs6blmoeu4rujcjtnci5beludirz2a")
	get("missing record", q+"3kzzzzzzzzzz2")
	get("missing collection", "repo=${alice.did}&collection=app.bsky.feed.like&rkey=x")
	get("repo on no server", "repo=did:plc:aaaaaaaaaaaaaaaaaaaaaaaa&collection="+post+"&rkey=x")
	get("record with a blob", q+"3kaaaaaaaaa2a")
	r.Do("describe by handle", Req{NSID: nsRepo + "describeRepo", Query: "repo=${alice.handle}"})
	r.Do("describe an empty repo", Req{NSID: nsRepo + "describeRepo", Query: "repo=${bob.did}"})
	r.quiet("other collections", write("alice", "applyWrites", "writes", []any{create(note, "a", jsonBody("$type", note)), create(profile, "self", jsonBody("$type", profile))}))
	r.Do("describe several collections", Req{NSID: nsRepo + "describeRepo", Query: "repo=${alice.did}"})
}

func repoListing(r *Run) {
	r.Account("alice")
	seedRepo(r)
	r.quiet("odd keys", write("alice", "applyWrites", "writes", []any{
		create(note, "a", jsonBody("$type", note, "n", 1)), create(note, "B", jsonBody("$type", note, "n", 2)),
		create(note, "a-b", jsonBody("$type", note, "n", 3)), create(note, "a.b", jsonBody("$type", note, "n", 4)),
		create(note, "a:b", jsonBody("$type", note, "n", 5)), create(note, "_", jsonBody("$type", note, "n", 6)),
		create(note, "~", jsonBody("$type", note, "n", 7)), create(note, "9", jsonBody("$type", note, "n", 8)),
	}))
	list := func(step, rest string) *Result {
		return r.Do(step, Req{NSID: nsRepo + "listRecords", Query: "repo=${alice.did}&collection=" + rest, Want: -1})
	}
	for _, dir := range []string{"", "&reverse=true"} {
		list("page 1"+dir, post+"&limit=2"+dir).Save("c1", "body.cursor")
		list("page 2"+dir, post+"&limit=2&cursor=${c1:q}"+dir).Save("c2", "body.cursor")
		list("page 3"+dir, post+"&limit=2&cursor=${c2:q}"+dir).Save("c3", "body.cursor")
		list("all"+dir, post+dir)
		list("exactly a full page"+dir, post+"&limit=5"+dir).Save("c4", "body.cursor")
		list("after the last"+dir, post+"&cursor=${c4:q}"+dir)
		list("key order"+dir, note+dir)
		list("key order, in pages"+dir, note+"&limit=3"+dir).Save("k1", "body.cursor")
		list("key order, second page"+dir, note+"&limit=3&cursor=${k1:q}"+dir)
	}
	list("empty collection", "app.bsky.feed.like")
	list("cursor that is no key", post+"&cursor=!!!")
	list("cursor with a slash", post+"&cursor=a/b")
	list("cursor past the end", post+"&cursor=0")
	list("rkeyStart", post+"&rkeyStart=3kaaaaaaaaa2c")
	list("rkeyEnd", post+"&rkeyEnd=3kaaaaaaaaa2c")
	r.Do("by handle", Req{NSID: nsRepo + "listRecords", Query: "repo=${alice.handle}&collection=" + post + "&limit=1"})
	r.Do("unknown repo", Req{NSID: nsRepo + "listRecords", Query: "repo=did:plc:aaaaaaaaaaaaaaaaaaaaaaaa&collection=" + post, Want: -1})
}

func syncArchive(r *Run) {
	r.Account("alice")
	r.Do("empty repo", Req{NSID: nsSync + "getRepo", Query: "did=${alice.did}"})
	r.Do("latest commit of an empty repo", Req{NSID: nsSync + "getLatestCommit", Query: "did=${alice.did}"})
	seedRepo(r)
	r.Do("full", Req{NSID: nsSync + "getRepo", Query: "did=${alice.did}"})
	r.Do("latest commit", Req{NSID: nsSync + "getLatestCommit", Query: "did=${alice.did}"}).Save("rev1", "body.rev").Save("commit1", "body.cid")
	r.quiet("one more", write("alice", "createRecord", "collection", post, "rkey", "3kbbbbbbbbb2b", "record", rec("later")))
	r.quiet("and one less", write("alice", "deleteRecord", "collection", post, "rkey", "3kaaaaaaaaa2c"))
	r.Do("since the previous rev", Req{NSID: nsSync + "getRepo", Query: "did=${alice.did}&since=${rev1}"})
	r.Do("latest commit again", Req{NSID: nsSync + "getLatestCommit", Query: "did=${alice.did}"}).Save("rev2", "body.rev").Save("commit2", "body.cid")
	r.Do("since the current rev", Req{NSID: nsSync + "getRepo", Query: "did=${alice.did}&since=${rev2}"})
	r.Do("since an old rev", Req{NSID: nsSync + "getRepo", Query: "did=${alice.did}&since=3kaaaaaaaaa2a"})
	r.Do("since a future rev", Req{NSID: nsSync + "getRepo", Query: "did=${alice.did}&since=3zzzzzzzzzzzz", Want: -1})
	for _, k := range []string{"3kaaaaaaaaa2b", "3kaaaaaaaaa2c", "3kzzzzzzzzzz2"} {
		r.Do("record proof "+k, Req{NSID: nsSync + "getRecord", Query: "did=${alice.did}&collection=" + post + "&rkey=" + k, Want: -1})
	}
	r.Do("record proof in an unused collection", Req{NSID: nsSync + "getRecord", Query: "did=${alice.did}&collection=com.example.none&rkey=x", Want: -1})
	blocks := func(step, cids string) {
		r.Do(step, Req{NSID: nsSync + "getBlocks", Query: "did=${alice.did}" + cids, Want: -1})
	}
	blocks("one block", "&cids=${cid}")
	blocks("two blocks", "&cids=${commit2}&cids=${cid}")
	blocks("one block twice", "&cids=${cid}&cids=${cid}")
	blocks("a replaced commit", "&cids=${commit1}")
	blocks("one known and one unknown", "&cids=${cid}&cids=bafyreidfayvfuwqa7qlnopdjiqrxzs6blmoeu4rujcjtnci5beludirz2a")
	blocks("a blob's cid", "&cids=${blob}")
	r.Do("status", Req{NSID: nsSync + "getRepoStatus", Query: "did=${alice.did}"})
	r.Do("getHead (deprecated)", Req{NSID: nsSync + "getHead", Query: "did=${alice.did}", Want: -1})
	r.Do("getCheckout (deprecated)", Req{NSID: nsSync + "getCheckout", Query: "did=${alice.did}", Want: -1})
}

func listRepos(r *Run) {
	for _, n := range []string{"alice", "bob", "carol"} {
		r.Account(n)
	}
	r.Become("deactivated", "bob")
	r.Become("takendown", "carol")
	r.Do("page of one", Req{NSID: nsSync + "listRepos", Query: "limit=1", Others: "repos"}).Save("c", "body.cursor")
	r.Do("next page", Req{NSID: nsSync + "listRepos", Query: "limit=1&cursor=${c:q}", Others: "repos"})
	r.Do("malformed cursor", Req{NSID: nsSync + "listRepos", Query: "cursor=nope", Want: -1, Others: "repos"})
	r.Do("malformed cursor with a separator", Req{NSID: nsSync + "listRepos", Query: "cursor=a::b", Want: -1, Others: "repos"})
	// Only this scenario's accounts are compared: others may differ between
	// servers because of earlier differences.
	r.Own("this scenario's accounts", nsSync+"listRepos", "limit=1000", "repos", "did")
}

// Own pages through a list on each server and compares the entries that
// belong to this scenario's accounts, in the order they were listed.
func (r *Run) Own(step, nsid, query, list, key string) {
	var trees [2]any
	for i, s := range r.env.sides {
		mine := map[string]bool{}
		for _, a := range r.accts {
			mine[r.vars[i][a+".did"]] = true
		}
		out, cursor := []any{}, ""
		for page := 0; page < 200; page++ {
			q := Req{NSID: nsid, Query: query}
			if cursor != "" {
				q.Query += "&cursor=" + escape(cursor)
			}
			b, err := r.build(i, "/xrpc/"+nsid, q, false)
			if err != nil {
				r.skip(step, err.Error())
				return
			}
			b.hdr.Set("X-Forwarded-For", r.freshIP())
			resp := s.send("GET", b.target, b.hdr, nil, false)
			v, err := parseJSON(resp.Raw)
			if resp.Status != 200 || err != nil {
				r.skip(step, fmt.Sprintf("server %s answered %d", s.Name, resp.Status))
				return
			}
			items, _ := dig(v, list).([]any)
			for _, it := range items {
				if d, _ := dig(it, key).(string); mine[d] {
					out = append(out, it)
				}
			}
			next, _ := dig(v, "cursor").(string)
			if next == "" || next == cursor {
				break
			}
			cursor = next
		}
		trees[i] = r.norm[i].value(step, "", out)
	}
	r.record(step, nsid, 200, 200, r.pairs.diff(trees[0], trees[1]), nsid+"?"+query+", all pages")
}

func subscribe(r *Run) {
	r.Account("alice")
	r.Events("everything so far has been delivered")
	r.Subscribe("malformed cursor", "cursor=abc", 1)
	r.Subscribe("float cursor", "cursor=1.5", 1)
	r.Subscribe("negative cursor", "cursor=-1", 1)
	r.Subscribe("empty cursor", "cursor=", 1)
	// Ahead of both: the reference counts events, cocoon uses microseconds.
	r.Subscribe("cursor in the future", "cursor=9007199254740991", 1)
	r.Subscribe("cursor 0", "cursor=0", 1)
	r.Subscribe("unknown parameter", "bogus=1", 1)
	r.Subscribe("no cursor", "", 1)
	r.Do("plain GET", Req{NSID: hoseNSID, Want: -1})
	r.Do("POST", Req{NSID: hoseNSID, Method: "POST", Want: -1})
}

func blobs(r *Run) {
	r.Account("alice")
	r.Account("bob")
	up := func(step, ct, body string) *Result {
		return r.Do(step, Req{NSID: nsRepo + "uploadBlob", Auth: "alice", Bytes: []byte(body), CT: ct, Want: -1}).Same("body.blob.ref.$link")
	}
	up("png", "image/png", string(png)).Save("png", "body.blob.ref.$link")
	up("png again", "image/png", string(png))
	up("png called jpeg", "image/jpeg", string(png))
	up("png called octet-stream", "application/octet-stream", string(png))
	up("png called anything", "*/*", string(png))
	up("text", "text/plain", "hello").Save("text", "body.blob.ref.$link")
	up("text with a charset", "text/plain; charset=utf-8", "hello charset")
	up("html", "text/html", "<html><script>alert(1)</script></html>").Save("html", "body.blob.ref.$link")
	up("svg", "image/svg+xml", `<svg xmlns="http://www.w3.org/2000/svg"/>`)
	up("JSON as a blob", "application/json", `{"a":1}`)
	up("no content type", "-", "untyped")
	up("malformed content type", "nope", "badly typed")
	up("mixed case content type", "Image/PNG", string(png)+" ")
	up("empty", "text/plain", "")
	up("empty without a type", "-", "")
	up("gzip encoded", "text/plain", "plain")
	r.Do("claims to be gzip", Req{NSID: nsRepo + "uploadBlob", Auth: "alice", Bytes: []byte("not gzip"), CT: "text/plain", Headers: map[string]string{"Content-Encoding": "gzip"}, Want: -1})
	r.Do("unknown content encoding", Req{NSID: nsRepo + "uploadBlob", Auth: "alice", Bytes: []byte("x"), CT: "text/plain", Headers: map[string]string{"Content-Encoding": "nope"}, Want: -1})
	up("at the size limit", "application/octet-stream", strings.Repeat("a", 5<<20))
	up("over the size limit", "application/octet-stream", strings.Repeat("a", 5<<20+1))

	get := func(step, did, blob string, h map[string]string) {
		r.Do(step, Req{NSID: nsSync + "getBlob", Query: "did=" + did + "&cid=" + blob, Headers: h, Want: -1})
	}
	get("unreferenced blob", "${alice.did}", "${png}", nil)
	r.Do("listed before use", Req{NSID: nsSync + "listBlobs", Query: "did=${alice.did}"})
	ref := func(v, mime string, size int) map[string]any {
		return jsonBody("$type", note, "b", jsonBody("$type", "blob", "ref", jsonBody("$link", "${"+v+"}"), "mimeType", mime, "size", size))
	}
	r.quiet("use them", write("alice", "applyWrites", "writes", []any{
		create(note, "png", ref("png", "image/png", len(png))), create(note, "png2", ref("png", "image/png", len(png))),
		create(note, "text", ref("text", "text/plain", 5)), create(note, "html", ref("html", "text/html", 38)),
	}))
	r.Events("records with blobs")
	get("png", "${alice.did}", "${png}", nil)
	get("text", "${alice.did}", "${text}", nil)
	get("html", "${alice.did}", "${html}", nil)
	get("with a range", "${alice.did}", "${text}", map[string]string{"Range": "bytes=0-1"})
	get("with if-none-match", "${alice.did}", "${text}", map[string]string{"If-None-Match": `"x"`})
	get("from another repo", "${bob.did}", "${png}", nil)
	get("unknown blob", "${alice.did}", "bafkreigh2akiscaildcqabsyg3dfr6chu3fgpregiymsck7e7aqa4s52zy", nil)
	r.Do("list", Req{NSID: nsSync + "listBlobs", Query: "did=${alice.did}"})
	r.Do("list page 1", Req{NSID: nsSync + "listBlobs", Query: "did=${alice.did}&limit=2"}).Save("c", "body.cursor")
	r.Do("list page 2", Req{NSID: nsSync + "listBlobs", Query: "did=${alice.did}&limit=2&cursor=${c:q}"})
	r.Do("list with a malformed cursor", Req{NSID: nsSync + "listBlobs", Query: "did=${alice.did}&cursor=nope", Want: -1})
	r.save(r.quiet("rev", Req{NSID: nsSync + "getLatestCommit", Query: "did=${alice.did}"}), "rev", "body.rev")
	r.Do("list since now", Req{NSID: nsSync + "listBlobs", Query: "did=${alice.did}&since=${rev}"})
	r.Do("list since long ago", Req{NSID: nsSync + "listBlobs", Query: "did=${alice.did}&since=3kaaaaaaaaa2a"})
	r.quiet("drop one use", write("alice", "deleteRecord", "collection", note, "rkey", "png2"))
	get("still used elsewhere", "${alice.did}", "${png}", nil)
	r.quiet("drop the last use", write("alice", "deleteRecord", "collection", note, "rkey", "png"))
	get("no longer used", "${alice.did}", "${png}", nil)
	r.Do("list after deletion", Req{NSID: nsSync + "listBlobs", Query: "did=${alice.did}"})
	r.Do("missing blobs", Req{NSID: nsRepo + "listMissingBlobs", Auth: "alice"})
	r.Do("blob limit in describeServer", Req{NSID: nsServer + "describeServer"})
}

func sessions(r *Run) {
	r.Account("alice")
	login := func(step, id, pw string) *Result {
		r.FreshIP()
		return r.Do(step, Req{NSID: nsServer + "createSession", JSON: jsonBody("identifier", id, "password", pw), Want: -1})
	}
	login("by handle", "${alice.handle}", "${alice.password}").Save("s1", "body.accessJwt").Save("r1", "body.refreshJwt")
	login("by email", "${alice.email}", "${alice.password}")
	login("by handle in another case", "${alice.Handle}", "${alice.password}")
	login("by email in another case", "${alice.Email}", "${alice.password}")
	login("by did", "${alice.did}", "${alice.password}")
	login("by handle with an at sign", "@${alice.handle}", "${alice.password}")
	login("by handle with spaces", " ${alice.handle} ", "${alice.password}")
	login("wrong password", "${alice.handle}", "nope")
	login("wrong password by email", "${alice.email}", "nope")
	login("unknown handle", "nobody.${host}", "nope")
	login("unknown email", "nobody@${host}", "nope")
	login("unknown did", "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa", "nope")
	login("password with a trailing space", "${alice.handle}", "${alice.password} ")
	login("very long password", "${alice.handle}", strings.Repeat("a", 600))
	r.Do("get session", Req{NSID: nsServer + "getSession", Auth: "Bearer ${s1}"})
	r.Do("refresh", Req{NSID: nsServer + "refreshSession", Method: "POST", Auth: "Bearer ${r1}"}).Save("s2", "body.accessJwt").Save("r2", "body.refreshJwt")
	r.Do("refresh again with the old token", Req{NSID: nsServer + "refreshSession", Method: "POST", Auth: "Bearer ${r1}", Want: -1}).Save("r3", "body.refreshJwt")
	r.Do("the old access token still works", Req{NSID: nsServer + "getSession", Auth: "Bearer ${s1}", Want: -1})
	r.Do("the new access token works", Req{NSID: nsServer + "getSession", Auth: "Bearer ${s2}"})
	r.Do("delete the session", Req{NSID: nsServer + "deleteSession", Method: "POST", Auth: "Bearer ${r2}"})
	r.Do("refresh after deletion", Req{NSID: nsServer + "refreshSession", Method: "POST", Auth: "Bearer ${r2}", Want: -1})
	r.Do("the access token after deletion", Req{NSID: nsServer + "getSession", Auth: "Bearer ${s2}", Want: -1})
	r.Do("delete the session again", Req{NSID: nsServer + "deleteSession", Method: "POST", Auth: "Bearer ${r2}", Want: -1})
	r.Forge("expiredR", "alice", "refresh", func(c map[string]any) { shift(c, -4*3600*24*100) }, nil)
	r.Do("delete an expired session", Req{NSID: nsServer + "deleteSession", Method: "POST", Auth: "Bearer ${expiredR}", Want: -1})
	r.Do("delete a session with an access token", Req{NSID: nsServer + "deleteSession", Method: "POST", Auth: "alice", Want: -1})
}

func signup(r *Run) {
	r.Account("alice")
	r.Do("describe the server", Req{NSID: nsServer + "describeServer"})
	n := 0
	up := func(step string, kv ...any) *Result {
		n++
		r.FreshIP()
		r.Set("h", fmt.Sprintf("n%d-${alice.handle}", n))
		r.Set("e", fmt.Sprintf("n%d-${alice.email}", n))
		b := jsonBody(append([]any{"handle", "${h}", "email", "${e}", "password", "hunter22222"}, kv...)...)
		for k, v := range b {
			if v == (omit{}) {
				delete(b, k)
			}
		}
		return r.Do(step, Req{NSID: nsServer + "createAccount", JSON: b, Want: -1})
	}
	up("plain").Save("new.access", "body.accessJwt").Save("new.did", "body.did")
	r.Do("its session", Req{NSID: nsServer + "getSession", Auth: "new"})
	r.Do("its status", Req{NSID: nsServer + "checkAccountStatus", Auth: "new"})
	r.PLC("its identity", "${new.did}")
	up("taken handle", "handle", "${alice.handle}")
	up("taken email", "email", "${alice.email}")
	up("taken email in upper case", "email", "${alice.Email}")
	up("no email", "email", omit{})
	up("no password", "password", omit{})
	up("empty email", "email", "")
	up("email without a domain", "email", "nobody")
	up("email with a space", "email", "a b@example.com")
	up("disposable email", "email", "x@mailinator.com")
	up("short password", "password", "x")
	up("password of 257 characters", "password", strings.Repeat("a", 257))
	up("password of 600 characters", "password", strings.Repeat("a", 600))
	for _, h := range [][2]string{
		{"upper case", "Upper${alice.handle}"}, {"too short", "ab.${host}"}, {"too long", "abcdefghijklmnopqrst.${host}"},
		{"reserved", "admin.${host}"}, {"two labels", "a.b.${host}"}, {"underscore", "a_bcd.${host}"}, {"leading hyphen", "-abcd.${host}"},
		{"trailing hyphen", "abcd-.${host}"}, {"double hyphen", "ab--${tag}.${host}"}, {"the bare host", "${host}"}, {"another domain", "someone.nx.zz"},
		{"disallowed tld", "someone.local"}, {"slur", "nazi-${tag}.${host}"}, {"digits only", "${number}.${host}"}, {"trailing dot", "abcd.${host}."},
	} {
		up("handle: "+h[0], "handle", h[1])
	}
	up("invite code not required", "inviteCode", "nope")
	up("recovery key", "recoveryKey", "${credentialKey}").Save("rk.did", "body.did")
	r.PLC("identity with a recovery key", "${rk.did}")
	up("bad recovery key", "recoveryKey", "nope")
	up("existing did without auth", "did", "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa")
	up("phone verification fields", "verificationCode", "1", "verificationPhone", "2")
	up("plcOp", "plcOp", jsonBody("type", "plc_operation"))
	r.Do("reserve a signing key", Req{NSID: nsServer + "reserveSigningKey", JSON: jsonBody("did", "did:plc:aaaaaaaaaaaaaaaaaaaaaaab")}).Save("k", "body.signingKey")
	r.Do("reserve it again", Req{NSID: nsServer + "reserveSigningKey", JSON: jsonBody("did", "did:plc:aaaaaaaaaaaaaaaaaaaaaaab")}).Save("k2", "body.signingKey")
}

// PLC compares what each server wrote to the PLC directory for a DID.
func (r *Run) PLC(step, did string) {
	var trees [2]any
	for i := range r.env.sides {
		d, err := r.expand(i, did)
		if err != nil {
			r.skip(step, err.Error())
			return
		}
		r.env.forgetKey(d)
		m, err := r.env.didData(d)
		if err != nil {
			r.harnessError(step, "%v", err)
			return
		}
		trees[i] = r.norm[i].value(step, "", any(m))
	}
	r.record(step, "PLC directory", 200, 200, r.pairs.diff(trees[0], trees[1]), "state of "+did)
}

func emailFlows(r *Run) {
	r.Account("alice")
	r.Account("bob")
	do := func(step, method string, body map[string]any) *Result {
		q := Req{NSID: nsServer + method, Method: "POST", Auth: "alice", Want: -1}
		if body != nil {
			q.JSON = body
		}
		return r.Do(step, q)
	}
	session := func(step string) { r.Do(step, Req{NSID: nsServer + "getSession", Auth: "alice"}) }
	do("request confirmation", "requestEmailConfirmation", nil)
	r.MailToken("confirmation mail", "alice", "t")
	do("confirm with a wrong token", "confirmEmail", jsonBody("email", "${alice.email}", "token", "AAAAA-AAAAA"))
	do("confirm another address", "confirmEmail", jsonBody("email", "other@example.com", "token", "${t}"))
	do("confirm", "confirmEmail", jsonBody("email", "${alice.email}", "token", "${t}"))
	session("session after confirming")
	do("confirm twice", "confirmEmail", jsonBody("email", "${alice.email}", "token", "${t}"))
	do("request confirmation when confirmed", "requestEmailConfirmation", nil)
	do("update a confirmed email without a token", "updateEmail", jsonBody("email", "second-${alice.email}"))
	do("request an update", "requestEmailUpdate", nil)
	r.MailToken("update mail", "alice", "u")
	do("update with a wrong token", "updateEmail", jsonBody("email", "second-${alice.email}", "token", "AAAAA-AAAAA"))
	do("update to a taken address", "updateEmail", jsonBody("email", "${bob.email}", "token", "${u}"))
	do("update to a malformed address", "updateEmail", jsonBody("email", "nope", "token", "${u}"))
	do("update", "updateEmail", jsonBody("email", "second-${alice.email}", "token", "${u}"))
	session("session after updating")
	do("update an unconfirmed email", "updateEmail", jsonBody("email", "third-${alice.email}"))
	do("turn on email 2FA unconfirmed", "updateEmail", jsonBody("email", "third-${alice.email}", "emailAuthFactor", true))
	do("request an update when unconfirmed", "requestEmailUpdate", nil)
	r.Do("updated address in a login", Req{NSID: nsServer + "createSession", Want: -1, JSON: jsonBody("identifier", "third-${alice.email}", "password", "${alice.password}")})
	r.Do("request confirmation for bob", Req{NSID: nsServer + "requestEmailConfirmation", Method: "POST", Auth: "bob"})
	r.MailToken("bob's confirmation mail", "bob", "b")
	r.Do("confirm in another case", Req{NSID: nsServer + "confirmEmail", Auth: "bob", Want: -1, JSON: jsonBody("email", "${bob.Email}", "token", "${b}")})
	r.Do("old address in a login", Req{NSID: nsServer + "createSession", Want: -1, JSON: jsonBody("identifier", "${alice.email}", "password", "${alice.password}")})
}

func passwordReset(r *Run) {
	r.Account("alice")
	r.Account("bob")
	do := func(step, method string, body map[string]any) *Result {
		r.FreshIP()
		return r.Do(step, Req{NSID: nsServer + method, JSON: body, Want: -1})
	}
	do("request for an unknown address", "requestPasswordReset", jsonBody("email", "nobody@${host}"))
	do("request", "requestPasswordReset", jsonBody("email", "${alice.email}"))
	r.MailToken("reset mail", "alice", "t")
	do("wrong token", "resetPassword", jsonBody("token", "AAAAA-AAAAA", "password", "new-password"))
	do("reset", "resetPassword", jsonBody("token", "${t}", "password", "new-password"))
	do("reset twice", "resetPassword", jsonBody("token", "${t}", "password", "newer-password"))
	login := func(step, pw string) {
		do(step, "createSession", jsonBody("identifier", "${alice.handle}", "password", pw))
	}
	login("the new password", "new-password")
	login("the old password", "${alice.password}")
	r.Do("an access token from before", Req{NSID: nsServer + "getSession", Auth: "alice", Want: -1})
	r.Do("a refresh token from before", Req{NSID: nsServer + "refreshSession", Method: "POST", Auth: "alice:refresh", Want: -1})
	do("request in another case", "requestPasswordReset", jsonBody("email", "${bob.Email}"))
	r.MailToken("bob's reset mail", "bob", "b")
	do("empty new password", "resetPassword", jsonBody("token", "${b}", "password", ""))
	r.Account("carol")
	do("request for carol", "requestPasswordReset", jsonBody("email", "${carol.email}"))
	r.MailToken("carol's reset mail", "carol", "c")
	for i := range r.vars {
		r.vars[i]["c"] = strings.ToLower(r.vars[i]["c"])
	}
	do("token in lower case", "resetPassword", jsonBody("token", "${c}", "password", "new-password"))
}

func lifecycle(r *Run) {
	r.Account("alice")
	r.Account("bob")
	seedRepo(r)
	r.Events("seed")
	// Cocoon ends a session's access tokens when it is refreshed, so every
	// refresh below uses up a session of its own.
	spares := []string{"deactivated", "reactivated", "taken down", "restored", "deleted"}
	for _, s := range spares {
		r.save(r.quiet("spare session", Req{NSID: nsServer + "createSession", JSON: jsonBody("identifier", "${alice.handle}", "password", "${alice.password}")}), "spare "+s, "body.refreshJwt")
	}
	look := func(when string) {
		for _, q := range []struct{ name, nsid, query string }{
			{"repo status", nsSync + "getRepoStatus", "did=${alice.did}"},
			{"latest commit", nsSync + "getLatestCommit", "did=${alice.did}"},
			{"record", nsRepo + "getRecord", "repo=${alice.did}&collection=" + post + "&rkey=3kaaaaaaaaa2b"},
			{"blob", nsSync + "getBlob", "did=${alice.did}&cid=${blob}"},
			{"resolve handle", nsIdentity + "resolveHandle", "handle=${alice.handle}"},
		} {
			r.Do(when+": "+q.name, Req{NSID: q.nsid, Query: q.query, Want: -1})
		}
		r.Do(when+": session", Req{NSID: nsServer + "getSession", Auth: "alice", Want: -1})
		r.Do(when+": refresh", Req{NSID: nsServer + "refreshSession", Method: "POST", Auth: "Bearer ${spare " + when + "}", Want: -1})
		r.Do(when+": login", Req{NSID: nsServer + "createSession", JSON: jsonBody("identifier", "${alice.handle}", "password", "${alice.password}"), Want: -1})
		r.Do(when+": login, allowTakendown", Req{NSID: nsServer + "createSession", JSON: jsonBody("identifier", "${alice.handle}", "password", "${alice.password}", "allowTakendown", true), Want: -1})
		r.Do(when+": wrong password", Req{NSID: nsServer + "createSession", JSON: jsonBody("identifier", "${alice.handle}", "password", "nope"), Want: -1})
		r.Do(when+": account status", Req{NSID: nsServer + "checkAccountStatus", Auth: "alice", Want: -1})
		// Cocoon takes writes to a deactivated account on purpose (#185), and
		// the new record would change every later answer. The status/ scenarios
		// cover that case.
		if when != "deactivated" {
			r.Do(when+": write", write("alice", "createRecord", "collection", note, "rkey", strings.ReplaceAll(when, " ", "-"), "record", jsonBody("$type", note)))
		}
		r.Do(when+": preferences", Req{NSID: "app.bsky.actor.getPreferences", Auth: "alice", Want: -1})
		r.Do(when+": service auth", Req{NSID: nsServer + "getServiceAuth", Auth: "alice", Query: "aud=did:web:appview.zz", Want: -1})
	}
	do := func(step, method string, body map[string]any) {
		q := Req{NSID: nsServer + method, Method: "POST", Auth: "alice", Want: -1}
		if body != nil {
			q.JSON = body
		}
		r.Do(step, q)
		r.Events(step)
	}
	do("deactivate", "deactivateAccount", jsonBody("deleteAfter", "2030-01-01T00:00:00.000Z"))
	look("deactivated")
	do("deactivate again", "deactivateAccount", jsonBody())
	do("activate", "activateAccount", nil)
	look("reactivated")
	do("activate again", "activateAccount", nil)
	admin := func(step string, body map[string]any) {
		r.Do(step, Req{NSID: nsAdmin + "updateSubjectStatus", Auth: "admin", JSON: body, Want: -1})
		r.Events(step)
	}
	admin("take down", takedown("${alice.did}", true))
	look("taken down")
	r.Do("subject status", Req{NSID: nsAdmin + "getSubjectStatus", Auth: "admin", Query: "did=${alice.did}"})
	admin("take down again", takedown("${alice.did}", true))
	admin("restore", takedown("${alice.did}", false))
	r.Do("a session from before the takedown", Req{NSID: nsServer + "getSession", Auth: "alice", Want: -1})
	r.signIn("alice") // cocoon may have ended it
	look("restored")
	r.Do("request deletion", Req{NSID: nsServer + "requestAccountDelete", Method: "POST", Auth: "alice", Want: -1})
	r.MailToken("deletion mail", "alice", "t")
	del := func(step, did, pw, tok string) {
		r.FreshIP()
		r.Do(step, Req{NSID: nsServer + "deleteAccount", Want: -1, JSON: jsonBody("did", did, "password", pw, "token", tok)})
	}
	del("delete with a wrong token", "${alice.did}", "${alice.password}", "AAAAA-AAAAA")
	del("delete with a wrong password", "${alice.did}", "nope", "${t}")
	del("delete another account", "${bob.did}", "${bob.password}", "${t}")
	del("delete", "${alice.did}", "${alice.password}", "${t}")
	r.Events("delete")
	del("delete again", "${alice.did}", "${alice.password}", "${t}")
	look("deleted")
	r.Do("sign up with the freed handle", Req{NSID: nsServer + "createAccount", Want: -1, JSON: jsonBody("handle", "${alice.handle}", "email", "${alice.email}", "password", "hunter22222")})
}

// signIn gives an account a new session, outside the comparison.
func (r *Run) signIn(name string) {
	resp := r.quiet("sign in", Req{NSID: nsServer + "createSession", JSON: jsonBody("identifier", "${"+name+".handle}", "password", "${"+name+".password}")})
	r.save(resp, name+".access", "body.accessJwt")
	r.save(resp, name+".refresh", "body.refreshJwt")
}

func handles(r *Run) {
	r.Account("alice")
	r.Account("bob")
	r.Events("signup")
	who := "alice"
	up := func(step, h string) {
		r.Do(step, Req{NSID: nsIdentity + "updateHandle", Auth: who, JSON: jsonBody("handle", h), Want: -1})
	}
	resolve := func(step, h string) {
		r.Do(step, Req{NSID: nsIdentity + "resolveHandle", Query: "handle=" + h, Want: -1})
	}
	up("to another local handle", "two-${alice.handle}")
	r.Events("to another local handle")
	r.PLC("identity after the change", "${alice.did}")
	r.Do("session shows it", Req{NSID: nsServer + "getSession", Auth: "alice"})
	resolve("the new handle", "two-${alice.handle}")
	resolve("the old handle", "${alice.handle}")
	up("to the same handle", "two-${alice.handle}")
	r.Events("to the same handle")
	up("to a taken handle", "${bob.handle}")
	up("to a reserved handle", "admin.${host}")
	up("to upper case", "Three-${alice.handle}")
	up("too short", "ab.${host}")
	up("too long", "abcdefghijklmnopqrst.${host}")
	up("two labels under the host", "a.b.${host}")
	up("a slur", "nazi-up-${tag}.${host}")
	// Another account: ten changes of handle in five minutes are the limit.
	who = "carol"
	r.Account(who)
	r.Events("another signup")
	up("to an external handle nobody has set up", "someone.nx.${zone}")
	r.txtFor("ext", "${carol.did}")
	up("to an external handle set up in DNS", "${ext}")
	r.Events("to an external handle")
	resolve("external handle", "${ext}")
	r.txtFor("wrong", "${bob.did}")
	up("to an external handle of someone else", "${wrong}")
	resolve("someone else's external handle", "${wrong}")
	resolve("unknown external handle", "someone.nx.${zone}")
	resolve("a host that refuses connections", "x.refused.${zone}")
	resolve("a host with a bad certificate", "x.badtls.${zone}")
	resolve("a host whose DNS fails", "x.servfail.${zone}")
	resolve("a host on a private address", "x.private.${zone}")
	resolve("unknown local handle", "nobody.${host}")
	resolve("the server's own name", "${host}")
	resolve("upper case", "${bob.Handle}")
}

// txtFor defines ${name}, a handle outside each server's domain, and points
// its DNS record at a DID.
func (r *Run) txtFor(name, did string) {
	for i, s := range r.env.sides {
		label := name + "-" + s.Name + r.tag
		v, err := r.expand(i, "did="+did)
		if err == nil {
			err = r.env.post("/txt", map[string]any{"name": "_atproto." + label + ".outside." + r.env.zone, "values": []string{v}})
		}
		if err != nil {
			r.harnessError("txt", "%v", err)
			return
		}
		r.norm[i].accounts[label] = name
		r.vars[i][name] = label + ".outside." + r.env.zone
	}
}

func plcOps(r *Run) {
	r.Account("alice")
	r.Events("signup")
	do := func(step, method string, body map[string]any) *Result {
		q := Req{NSID: nsIdentity + method, Method: "POST", Auth: "alice", Want: -1}
		if body != nil {
			q.JSON = body
		}
		return r.Do(step, q)
	}
	r.Do("recommended credentials", Req{NSID: nsIdentity + "getRecommendedDidCredentials", Auth: "alice"})
	r.PLC("identity at signup", "${alice.did}")
	do("sign without a token", "signPlcOperation", jsonBody("alsoKnownAs", []any{"at://x.zz"}))
	do("request a signature", "requestPlcOperationSignature", nil)
	r.MailToken("signature mail", "alice", "t")
	do("sign with a wrong token", "signPlcOperation", jsonBody("token", "AAAAA-AAAAA"))
	signed := do("sign", "signPlcOperation", jsonBody("token", "${t}", "alsoKnownAs", []any{"at://${alice.handle}", "at://other.zz"}))
	do("sign twice with one token", "signPlcOperation", jsonBody("token", "${t}"))
	do("submit an invalid operation", "submitPlcOperation", jsonBody("operation", jsonBody("type", "plc_operation")))
	do("submit no operation", "submitPlcOperation", jsonBody())
	if signed.ran {
		for i, resp := range signed.resp {
			if op := dig(resp.Body, "operation"); op != nil {
				r.vars[i]["op"] = render(op)
			}
		}
		submit := func(step, body string) {
			r.Do(step, Req{NSID: nsIdentity + "submitPlcOperation", Auth: "alice", Body: body, Want: -1})
		}
		submit("submit", `{"operation":${op}}`)
		r.Events("submit")
		r.PLC("identity after submitting", "${alice.did}")
		submit("submit the same operation again", `{"operation":${op}}`)
	}
	for _, c := range []struct {
		step string
		body map[string]any
	}{
		{"handle dropped", jsonBody("alsoKnownAs", []any{})},
		{"another service endpoint", jsonBody("services", jsonBody("atproto_pds", jsonBody("type", "AtprotoPersonalDataServer", "endpoint", "https://elsewhere.zz")))},
		{"another signing key", jsonBody("verificationMethods", jsonBody("atproto", "${credentialKey}"))},
		{"without the server's rotation key", jsonBody("rotationKeys", []any{"${credentialKey}"})},
	} {
		r.Account("alice")
		do("request: "+c.step, "requestPlcOperationSignature", nil)
		r.MailToken("mail: "+c.step, "alice", "t")
		c.body["token"] = "${t}"
		res := do("sign: "+c.step, "signPlcOperation", c.body)
		if !res.ran {
			continue
		}
		for i, resp := range res.resp {
			if op := dig(resp.Body, "operation"); op != nil {
				r.vars[i]["op"] = render(op)
			}
		}
		r.Do("submit: "+c.step, Req{NSID: nsIdentity + "submitPlcOperation", Auth: "alice", Body: `{"operation":${op}}`, Want: -1})
	}
}

func adminSubjects(r *Run) {
	r.Account("alice")
	seedRepo(r)
	uri := "at://${alice.did}/" + post + "/3kaaaaaaaaa2b"
	get := func(step, q string) {
		r.Do(step, Req{NSID: nsAdmin + "getSubjectStatus", Auth: "admin", Query: q, Want: -1})
	}
	set := func(step string, subject map[string]any, applied any) {
		b := jsonBody("subject", subject)
		if applied != nil {
			b["takedown"] = jsonBody("applied", applied, "ref", "x")
		}
		r.Do(step, Req{NSID: nsAdmin + "updateSubjectStatus", Auth: "admin", JSON: b, Want: -1})
	}
	strong := jsonBody("$type", nsRepo+"strongRef", "uri", uri, "cid", "${cid}")
	blob := jsonBody("$type", nsAdmin+"defs#repoBlobRef", "did", "${alice.did}", "cid", "${blob}")
	get("no subject", "")
	get("record", "uri="+escape(uri))
	get("missing record", "uri="+escape("at://${alice.did}/"+post+"/3kzzzzzzzzzz2"))
	get("blob", "did=${alice.did}&blob=${blob}")
	get("blob without a did", "blob=${blob}")
	get("unknown account", "did=did:plc:aaaaaaaaaaaaaaaaaaaaaaaa")
	set("take down a record", strong, true)
	get("record taken down", "uri="+escape(uri))
	r.Do("read it", Req{NSID: nsRepo + "getRecord", Query: "repo=${alice.did}&collection=" + post + "&rkey=3kaaaaaaaaa2b", Want: -1})
	r.Do("list it", Req{NSID: nsRepo + "listRecords", Query: "repo=${alice.did}&collection=" + post})
	set("restore the record", strong, false)
	set("take down a blob", blob, true)
	get("blob taken down", "did=${alice.did}&blob=${blob}")
	r.Do("read the blob", Req{NSID: nsSync + "getBlob", Query: "did=${alice.did}&cid=${blob}", Want: -1})
	r.Do("upload the blob again", Req{NSID: nsRepo + "uploadBlob", Auth: "alice", Bytes: png, CT: "image/png", Want: -1})
	set("restore the blob", blob, false)
	r.Do("read the restored blob", Req{NSID: nsSync + "getBlob", Query: "did=${alice.did}&cid=${blob}", Want: -1})
	set("no change asked", jsonBody("$type", nsAdmin+"defs#repoRef", "did", "${alice.did}"), nil)
	set("unknown account", jsonBody("$type", nsAdmin+"defs#repoRef", "did", "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa"), true)
	set("unknown subject type", jsonBody("$type", "com.example.thing", "did", "${alice.did}"), true)
	r.Do("deactivate through admin", Req{NSID: nsAdmin + "updateSubjectStatus", Auth: "admin", Want: -1, JSON: jsonBody("subject", jsonBody("$type", nsAdmin+"defs#repoRef", "did", "${alice.did}"), "deactivated", jsonBody("applied", true))})
	get("account deactivated through admin", "did=${alice.did}")
	r.Events("admin actions")
}

func httpRoutes(r *Run) {
	r.Account("alice")
	for _, p := range []string{"/", "/robots.txt", "/xrpc/_health", "/.well-known/did.json", "/.well-known/atproto-did",
		"/.well-known/oauth-protected-resource", "/.well-known/oauth-authorization-server", "/oauth/jwks", "/favicon.ico", "/nope", "/xrpc", "/xrpc/",
		"/xrpc/nope", "/xrpc/com.example.nope", "/xrpc/com.atproto.server.nope", "/xrpc/com.atproto.server.describeServer/", "//xrpc/com.atproto.server.describeServer",
		"/xrpc/COM.ATPROTO.SERVER.DESCRIBESERVER", "/xrpc/com.atproto.server.describeServer%2F", "/xrpc/com.atproto.repo.strongRef"} {
		for _, m := range []string{"GET", "HEAD", "POST", "OPTIONS"} {
			r.Do(m+" "+p, Req{Path: p, Method: m, Want: -1})
		}
	}
	for _, n := range []string{"com.example.nope", "com.atproto.server.nope", "nope", "com.atproto.sync.notifyOfUpdate", "com.atproto.temp.checkHandleAvailability", "app.bsky.actor.nope"} {
		r.Do("signed in GET "+n, Req{NSID: n, Auth: "alice", Want: -1})
		r.Do("signed in POST "+n, Req{NSID: n, Auth: "alice", JSON: jsonBody(), Want: -1})
	}
	for _, h := range []string{"${alice.handle}", "${alice.Handle}", "nobody.${host}", "${host}", "elsewhere.zz", "${alice.handle}:443"} {
		r.Do("well-known at "+h, Req{Path: "/.well-known/atproto-did", Headers: map[string]string{"Host": h}, Want: -1})
	}
	r.Do("well-known behind a proxy", Req{Path: "/.well-known/atproto-did", Headers: map[string]string{"X-Forwarded-Host": "${alice.handle}"}, Want: -1})
	for _, h := range []string{"gzip", "br", "deflate", "*", "gzip;q=0"} {
		r.Do("health, accept-encoding "+h, Req{Path: "/xrpc/_health", Headers: map[string]string{"Accept-Encoding": h}})
	}
	r.Do("very long query", Req{NSID: nsServer + "describeServer", Query: "x=" + strings.Repeat("a", 20000), Want: -1})
	r.Do("two authorization values", Req{NSID: nsServer + "getSession", Auth: "Bearer ${alice.access}, Bearer x", Want: -1})
}
