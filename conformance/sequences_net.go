package main

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/haileyok/cocoon/conformance/internal/wire"
)

var jsonHeaders = http.Header{"Content-Type": {"application/json; charset=utf-8"}}

// proxying covers methods neither server implements, and how each passes
// them on. Upstream compares what confnet received.
func proxying(r *Run) {
	r.Account("alice")
	appview := "appview." + r.env.zone
	get := func(step, nsid, query string, h map[string]string) *Result {
		return r.Do(step, Req{NSID: nsid, Query: query, Auth: "alice", Headers: h, Want: -1, Upstream: true})
	}
	get("to the AppView", "app.bsky.feed.getLikes", "uri=at%3A%2F%2Fx%2Fy%2Fz&limit=5", nil)
	get("odd query text", "app.bsky.feed.getLikes", "a=%20&a=+&b&c=%C3%A9&d=a/b&&e=%", nil)
	get("client headers", "app.bsky.feed.getLikes", "", map[string]string{
		"Accept-Language": "fr,en;q=0.5", "Atproto-Accept-Labelers": "did:plc:abc;redact", "X-Bsky-Topics": "a,b", "X-Atproto-Thing": "1",
		"Accept-Encoding": "gzip", "Accept": "application/json", "Cookie": "a=b", "X-Custom": "x", "If-None-Match": `"e"`, "Referer": "https://x.zz"})
	r.Do("without auth", Req{NSID: "app.bsky.feed.getLikes", Want: -1, Upstream: true})
	r.Do("with a refresh token", Req{NSID: "app.bsky.feed.getLikes", Auth: "alice:refresh", Want: -1, Upstream: true})
	r.Do("POST", Req{NSID: "app.bsky.graph.muteActor", Auth: "alice", JSON: jsonBody("actor", "x"), Want: -1, Upstream: true})
	r.Do("POST without a body", Req{NSID: "app.bsky.graph.muteActor", Method: "POST", Auth: "alice", Want: -1, Upstream: true})
	r.Do("POST with bytes", Req{NSID: "app.bsky.video.uploadVideo", Auth: "alice", Bytes: png, CT: "video/mp4", Want: -1, Upstream: true})
	r.Do("POST gzip", Req{NSID: "app.bsky.graph.muteActor", Auth: "alice", Bytes: []byte("\x1f\x8b\x08junk"), Headers: map[string]string{"Content-Encoding": "gzip"}, Want: -1, Upstream: true})
	r.Do("PUT", Req{NSID: "app.bsky.graph.muteActor", Method: "PUT", Auth: "alice", JSON: jsonBody(), Want: -1, Upstream: true})
	r.Do("HEAD", Req{NSID: "app.bsky.feed.getLikes", Method: "HEAD", Auth: "alice", Want: -1, Upstream: true})
	r.Do("createReport", Req{NSID: "com.atproto.moderation.createReport", Auth: "alice", Want: -1, Upstream: true,
		JSON: jsonBody("reasonType", "com.atproto.moderation.defs#reasonSpam", "subject", jsonBody("$type", nsAdmin+"defs#repoRef", "did", "${alice.did}"))})
	r.Do("queryLabels without auth", Req{NSID: "com.atproto.label.queryLabels", Query: "uriPatterns=*", Want: -1, Upstream: true})
	get("queryLabels", "com.atproto.label.queryLabels", "uriPatterns=*", nil)
	get("age assurance state", "app.bsky.ageassurance.getState", "countryCode=GB", nil)
	get("an unknown app.bsky method", "app.bsky.nope.nope", "", nil)
	get("an unknown com.atproto method", "com.atproto.nope", "", nil)
	get("a method outside every namespace", "com.example.thing", "", nil)
	get("a name that is not an nsid", "nope", "", nil)

	proxy := func(v string) map[string]string { return map[string]string{"Atproto-Proxy": v} }
	chat := "did:web:chat." + r.env.zone
	for _, c := range [][2]string{
		{"chat", chat + "#bsky_chat"}, {"another service id", chat + "#nope"}, {"no service id", chat}, {"an empty service id", chat + "#"},
		{"no did", "#bsky_chat"}, {"two hashes", chat + "#a#b"}, {"a space", chat + " #bsky_chat"}, {"not a did", "nope#bsky_chat"},
		{"an unknown did:web", "did:web:nobody.nx." + r.env.zone + "#x"}, {"an unknown did:plc", "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa#x"},
		{"an unsupported did", "did:key:zabc#x"}, {"an empty value", ""}, {"the AppView by name", "did:web:" + appview + "#bsky_appview"},
		{"the AppView with another id", "did:web:" + appview + "#nope"}, {"this server", "did:web:${host}#atproto_pds"},
	} {
		get("proxy header: "+c[0], "chat.bsky.convo.listConvos", "", proxy(c[1]))
	}
	get("chat method without a proxy header", "chat.bsky.convo.listConvos", "", nil)
	get("a local method with a proxy header", nsServer+"getSession", "", proxy(chat+"#bsky_chat"))
	get("a local public method with a proxy header", nsServer+"describeServer", "", proxy(chat+"#bsky_chat"))
	get("getRecord with a proxy header", nsRepo+"getRecord", "repo=${alice.did}&collection="+post+"&rkey=x", proxy("did:web:"+appview+"#bsky_appview"))
	get("getRecord of a repo elsewhere", nsRepo+"getRecord", "repo=did:plc:aaaaaaaaaaaaaaaaaaaaaaaa&collection="+post+"&rkey=x", nil)
	get("describeRepo of a repo elsewhere", nsRepo+"describeRepo", "repo=did:plc:aaaaaaaaaaaaaaaaaaaaaaaa", nil)

	answer := func(step string, u Upstream) {
		u.Host, u.Path = appview, "/xrpc/app.bsky.feed.getLikes"
		r.Respond(u)
		r.Do("upstream: "+step, Req{NSID: "app.bsky.feed.getLikes", Auth: "alice", Want: -1})
	}
	answer("an XRPC error", Upstream{Status: 400, Headers: jsonHeaders, Body: []byte(`{"error":"NotFound","message":"nope","extra":1}`)})
	answer("an error without a message", Upstream{Status: 404, Headers: jsonHeaders, Body: []byte(`{"error":"NotFound"}`)})
	answer("an error that is not JSON", Upstream{Status: 400, Headers: http.Header{"Content-Type": {"text/html"}}, Body: []byte("<h1>no</h1>")})
	answer("JSON that is no XRPC error", Upstream{Status: 400, Headers: jsonHeaders, Body: []byte(`{"a":1}`)})
	for _, st := range []int{401, 403, 429, 500, 501, 502, 503, 504} {
		answer(fmt.Sprintf("status %d", st), Upstream{Status: st, Headers: http.Header{"Content-Type": {"application/json"}, "Retry-After": {"7"}, "Ratelimit-Limit": {"5"}, "Ratelimit-Remaining": {"0"}}, Body: []byte(`{"error":"X","message":"m"}`)})
	}
	answer("empty 200", Upstream{Status: 200})
	answer("204", Upstream{Status: 204})
	answer("redirect", Upstream{Status: 302, Headers: http.Header{"Location": {"https://elsewhere.zz/"}}})
	answer("hangs up", Upstream{Hangup: true})
	answer("many headers", Upstream{Status: 200, Body: []byte(`{}`), Headers: http.Header{
		"Content-Type": {"application/json; charset=utf-8"}, "Atproto-Repo-Rev": {"3kaaaaaaaaa2a"}, "Atproto-Content-Labelers": {"did:plc:x"}, "Content-Language": {"fr"},
		"Cache-Control": {"public, max-age=5"}, "Etag": {`"e"`}, "Set-Cookie": {"a=b"}, "X-Custom": {"1"}, "Retry-After": {"1"}, "Vary": {"X"}, "Access-Control-Allow-Origin": {"https://x.zz"}, "Last-Modified": {"Thu, 01 Jan 2026 00:00:00 GMT"}}})
	answer("binary", Upstream{Status: 200, Headers: http.Header{"Content-Type": {"image/png"}, "Content-Disposition": {"inline"}}, Body: png})
	r.forget(appview)

	// getFeed asks the AppView who serves a feed, then names that service in
	// the token.
	r.Respond(Upstream{Host: appview, Path: "/xrpc/app.bsky.feed.getFeedGenerator", Headers: jsonHeaders, Body: []byte(`{"view":{"uri":"at://x/app.bsky.feed.generator/y","did":"did:web:feedgen.` + r.env.zone + `"},"isOnline":true,"isValid":true}`)})
	r.Respond(Upstream{Host: appview, Path: "/xrpc/com.atproto.repo.getRecord", Headers: jsonHeaders, Body: []byte(`{"uri":"at://x/app.bsky.feed.generator/y","value":{"$type":"app.bsky.feed.generator","did":"did:web:feedgen.` + r.env.zone + `","displayName":"f","createdAt":"2026-01-01T00:00:00Z"}}`)})
	get("getFeed", "app.bsky.feed.getFeed", "feed=at://did:plc:aaaaaaaaaaaaaaaaaaaaaaaa/app.bsky.feed.generator/y&limit=3", nil)
	get("getFeed without a feed", "app.bsky.feed.getFeed", "", nil)
	get("getFeed with a malformed feed", "app.bsky.feed.getFeed", "feed=nope", nil)
	r.forget(appview)

	// Read after write: the AppView hasn't seen the account's latest records.
	r.save(r.quiet("rev", Req{NSID: nsSync + "getLatestCommit", Query: "did=${alice.did}"}), "oldRev", "body.rev")
	r.quiet("new profile", write("alice", "putRecord", "collection", profile, "rkey", "self", "record", jsonBody("$type", profile, "displayName", "New name", "description", "New text")))
	r.quiet("new post", write("alice", "createRecord", "collection", post, "rkey", "3kaaaaaaaaa2b", "record", rec("fresh")))
	view := func(i int) string {
		return fmt.Sprintf(`{"did":%q,"handle":%q,"displayName":"Old name"}`, r.vars[i]["alice.did"], r.vars[i]["alice.handle"])
	}
	for _, c := range []struct {
		nsid, query string
		body        func(i int) string
	}{
		{"app.bsky.actor.getProfile", "actor=${alice.did}", view},
		{"app.bsky.actor.getProfiles", "actors=${alice.did}", func(i int) string { return `{"profiles":[` + view(i) + `]}` }},
		{"app.bsky.feed.getAuthorFeed", "actor=${alice.did}", func(int) string { return `{"feed":[]}` }},
		{"app.bsky.feed.getTimeline", "", func(int) string { return `{"feed":[]}` }},
		{"app.bsky.feed.getActorLikes", "actor=${alice.did}", func(int) string { return `{"feed":[]}` }},
	} {
		var trees [2]any
		req := Req{NSID: c.nsid, Query: c.query, Auth: "alice", Want: -1}
		for i, s := range r.env.sides {
			h := jsonHeaders.Clone()
			h.Set("Atproto-Repo-Rev", r.vars[i]["oldRev"])
			r.Respond(Upstream{Host: appview, Path: "/xrpc/" + c.nsid, Headers: h, Body: []byte(c.body(i))})
			b, err := r.build(i, "/xrpc/"+c.nsid, req, false)
			if err != nil {
				r.skip(c.nsid, err.Error())
				return
			}
			resp := s.send("GET", b.target, b.hdr, nil, false)
			trees[i] = map[string]any{
				"status": json.Number(fmt.Sprint(resp.Status)), "headers": r.norm[i].headers(c.nsid, resp.Headers),
				"body": r.norm[i].value(c.nsid, "", r.decodeBody(resp.Headers, resp.Raw, false)),
			}
		}
		r.record("read after write: "+c.nsid, c.nsid, 200, 200, r.pairs.diff(trees[0], trees[1]), "GET "+c.nsid+"?"+c.query+" with an AppView answer older than the account's last write")
	}
	r.forget(appview)
}

func (r *Run) forget(host string) {
	req, _ := http.NewRequest("DELETE", r.env.control+"/respond?host="+host, nil)
	if resp, err := http.DefaultClient.Do(req); err != nil || resp.StatusCode != 200 {
		r.harnessError("forget", "%v", err)
	}
}

// ---- Migration: an account arrives from another server, with its repo.

type mover struct {
	key     *wire.Key // its signing key and rotation key
	did     string
	lastCID string
}

func cborMust(v any) []byte {
	b, err := encodeCBOR(v)
	if err != nil {
		panic(err)
	}
	return b
}

func cidOf(b []byte) (raw []byte, s string) {
	sum := sha256.Sum256(b)
	raw = append([]byte{0x01, 0x71, 0x12, 0x20}, sum[:]...)
	return raw, cidString(raw)
}

// plcOp builds and signs a PLC operation.
func (m *mover) plcOp(handle, endpoint string, prev any) map[string]any {
	k := "did:key:" + m.key.Multikey()
	op := map[string]any{
		"type": "plc_operation", "rotationKeys": []any{k}, "verificationMethods": map[string]any{"atproto": k},
		"alsoKnownAs": []any{"at://" + handle},
		"services":    map[string]any{"atproto_pds": map[string]any{"type": "AtprotoPersonalDataServer", "endpoint": endpoint}},
		"prev":        prev,
	}
	return m.sign(op)
}

func (m *mover) sign(op map[string]any) map[string]any {
	delete(op, "sig")
	op["sig"] = base64.RawURLEncoding.EncodeToString(m.key.Sign(cborMust(op)))
	return op
}

// newMover creates a did:plc whose home is another server.
func (r *Run) newMover(name string) [2]*mover {
	var out [2]*mover
	for i, s := range r.env.sides {
		m := &mover{key: wire.NewKey()}
		op := m.plcOp(name+".old-pds."+r.env.zone, "https://old-pds."+r.env.zone, nil)
		raw := cborMust(op)
		sum := sha256.Sum256(raw)
		m.did = "did:plc:" + strings.ToLower(base32.StdEncoding.EncodeToString(sum[:]))[:24]
		_, m.lastCID = cidOf(raw)
		b, _ := json.Marshal(op)
		resp, err := http.Post(r.env.plc+"/"+m.did, "application/json", strings.NewReader(string(b)))
		if err != nil || resp.StatusCode != 200 {
			r.harnessError("new "+name, "PLC refused the genesis operation: %v %v", resp, err)
			return out
		}
		v, label := r.vars[i], name+strings.ToLower(rand.Text()[:6])
		r.norm[i].accounts[label] = name
		v[name+".did"], v[name+".handle"], v[name+".email"], v[name+".password"] = m.did, label+"."+s.Host, label+"@"+s.Host, "hunter22222"
		r.norm[i].bind(m.did, "<did:"+name+">")
		r.norm[i].bind(m.key.Multikey(), "<key:"+name+".old>")
		out[i] = m
	}
	r.accts = append(r.accts, name)
	return out
}

// identityDrift changes an account's handle in the PLC directory behind the
// server's back, which the owner of a recovery key can do.
func identityDrift(r *Run) {
	ms := [2]*mover{{key: wire.NewKey()}, {key: wire.NewKey()}}
	for i := range ms {
		r.vars[i]["recovery"] = "did:key:" + ms[i].key.Multikey()
	}
	r.Do("sign up with a recovery key", Req{NSID: nsServer + "createAccount", JSON: jsonBody("handle", "drift${tag}.${host}", "email", "drift${tag}@${host}", "password", "hunter22222", "recoveryKey", "${recovery}")}).Save("drift.did", "body.did").Save("drift.access", "body.accessJwt")
	for i := range ms {
		did := r.vars[i]["drift.did"]
		if did == "" {
			r.skip("change the handle", "signing up failed")
			return
		}
		var last struct {
			Operation map[string]any
			CID       string
		}
		resp, err := http.Get(r.env.plc + "/" + did + "/log/audit")
		if err != nil {
			r.harnessError("change the handle", "%v", err)
			return
		}
		var log []json.RawMessage
		err = json.NewDecoder(resp.Body).Decode(&log)
		resp.Body.Close()
		if err != nil || len(log) == 0 || json.Unmarshal(log[len(log)-1], &last) != nil {
			r.harnessError("change the handle", "reading the PLC log of %s: %v", did, err)
			return
		}
		ms[i].did = did
		last.Operation["prev"], last.Operation["alsoKnownAs"] = last.CID, []any{"at://moved." + r.env.zone}
		b, _ := json.Marshal(ms[i].sign(last.Operation))
		resp, err = http.Post(r.env.plc+"/"+did, "application/json", strings.NewReader(string(b)))
		if err != nil || resp.StatusCode != 200 {
			r.harnessError("change the handle", "PLC refused the operation: %v %v", resp, err)
			return
		}
	}
	// The reference read the old document at signup and keeps it for an hour. A
	// service token whose signature is wrong makes it read again, but only if
	// the algorithm is right, so this is a real token with its end changed.
	// Cocoon won't issue one for itself; it gets one signed with another key.
	r.serviceAuth("forged", ms, func(c map[string]any) { c["lxm"] = nsRepo + "uploadBlob" })
	resp := r.quiet("service token", Req{NSID: nsServer + "getServiceAuth", Auth: "drift", Query: "aud=did:web:${host}&lxm=" + nsRepo + "uploadBlob"})
	r.save(resp, "real", "body.token")
	for i := range r.vars {
		if t := r.vars[i]["real"]; t != "" {
			end := "AAAA"
			if strings.HasSuffix(t, end) {
				end = "BBBB"
			}
			r.vars[i]["forged"] = t[:len(t)-4] + end
		}
	}
	r.Do("a service token with a bad signature", Req{NSID: nsRepo + "uploadBlob", Auth: "Bearer ${forged}", Bytes: []byte("x"), CT: "text/plain", Want: -1})
	res := r.Do("describe after the handle moved", Req{NSID: nsRepo + "describeRepo", Query: "repo=${drift.did}"})
	for i, s := range r.env.sides {
		if v, _ := res.resp[i].get("body.handleIsCorrect"); s.Kind == "ref" && v != false {
			r.harnessError(res.step, "the reference still holds the old document: handleIsCorrect is %v", v)
		}
	}
	r.Do("session after the handle moved", Req{NSID: nsServer + "getSession", Auth: "drift"})
	r.Do("account status after the handle moved", Req{NSID: nsServer + "checkAccountStatus", Auth: "drift"})
}

// serviceAuth defines ${as}: a token the mover's old key signed.
func (r *Run) serviceAuth(as string, ms [2]*mover, change func(claims map[string]any)) {
	for i, s := range r.env.sides {
		now := time.Now().Unix()
		c := map[string]any{"iss": ms[i].did, "aud": "did:web:" + s.Host, "iat": now, "exp": now + 60, "lxm": nsServer + "createAccount", "jti": rand.Text()}
		if change != nil {
			change(c)
		}
		r.vars[i][as] = ms[i].key.SignJWT(map[string]any{"typ": "JWT"}, c)
	}
}

type car struct{ buf []byte }

func newCAR(roots ...[]byte) *car {
	links := []any{}
	for _, r := range roots {
		links = append(links, map[string]any{"$link": cidString(r)})
	}
	c := &car{}
	c.frame(cborMust(map[string]any{"version": json.Number("1"), "roots": links}))
	return c
}

func (c *car) frame(parts ...[]byte) {
	n := 0
	for _, p := range parts {
		n += len(p)
	}
	c.buf = binary.AppendUvarint(c.buf, uint64(n))
	for _, p := range parts {
		c.buf = append(c.buf, p...)
	}
}

func (c *car) block(v any) (raw []byte) {
	b := cborMust(v)
	raw, _ = cidOf(b)
	c.frame(raw, b)
	return raw
}

// repoCAR builds a signed repo with the records given, whose keys must all
// belong in the tree's bottom layer.
func (m *mover) repoCAR(recs map[string]any, change func(commit map[string]any)) []byte {
	body := &car{}
	entries, prev := []any{}, ""
	for _, k := range sortedKeys(recs) {
		if sum := sha256.Sum256([]byte(k)); sum[0]>>6 == 0 {
			panic("key " + k + " is not in the bottom layer")
		}
		raw := body.block(recs[k])
		p := 0
		for p < len(prev) && p < len(k) && prev[p] == k[p] {
			p++
		}
		entries = append(entries, map[string]any{"p": json.Number(fmt.Sprint(p)), "t": nil,
			"k": map[string]any{"$bytes": base64.RawStdEncoding.EncodeToString([]byte(k[p:]))}, "v": map[string]any{"$link": cidString(raw)}})
		prev = k
	}
	data := body.block(map[string]any{"l": nil, "e": entries})
	commit := map[string]any{"did": m.did, "version": json.Number("3"), "rev": "3kaaaaaaaaa2z", "prev": nil, "data": map[string]any{"$link": cidString(data)}}
	if change != nil {
		change(commit)
	}
	commit["sig"] = map[string]any{"$bytes": base64.RawStdEncoding.EncodeToString(m.key.Sign(cborMust(commit)))}
	root := body.block(commit)
	return append(newCAR(root).buf, body.buf...)
}

// bottomKey finds a record key under prefix that belongs in the bottom layer.
func bottomKey(prefix string) string {
	for i := 0; ; i++ {
		k := fmt.Sprintf("%s%d", prefix, i)
		if sum := sha256.Sum256([]byte(k)); sum[0]>>6 != 0 {
			return k
		}
	}
}

// arrive makes a mover and signs it up on both servers, outside the
// comparison.
func (r *Run) arrive(name string) ([2]*mover, bool) {
	ms := r.newMover(name)
	if ms[0] == nil || ms[1] == nil {
		return ms, false
	}
	r.serviceAuth("sa", ms, nil)
	resp := r.quiet("arrive", Req{NSID: nsServer + "createAccount", Auth: "Bearer ${sa}", JSON: signupFor(name)})
	r.save(resp, name+".access", "body.accessJwt")
	return ms, r.vars[0][name+".access"] != "" && r.vars[1][name+".access"] != ""
}

func signupFor(name string) map[string]any {
	return jsonBody("did", "${"+name+".did}", "handle", "${"+name+".handle}", "email", "${"+name+".email}", "password", "${"+name+".password}")
}

func (r *Run) importCAR(step, name string, ms [2]*mover, build func(m *mover) []byte) {
	var bodies [2]string
	for i, m := range ms {
		bodies[i] = string(build(m))
	}
	r.DoBytes(step, Req{NSID: nsRepo + "importRepo", Method: "POST", Auth: name, CT: "application/vnd.ipld.car", Want: -1}, bodies)
}

func migration(r *Run) {
	ms := r.newMover("mover")
	if ms[0] == nil || ms[1] == nil {
		return
	}
	create := func(step, auth string) *Result {
		r.FreshIP()
		return r.Do(step, Req{NSID: nsServer + "createAccount", Auth: auth, JSON: signupFor("mover"), Want: -1})
	}
	create("without auth", "")
	for _, c := range []struct {
		name   string
		change func(map[string]any)
	}{
		{"for another server", func(c map[string]any) { c["aud"] = "did:web:elsewhere.zz" }},
		{"for another method", func(c map[string]any) { c["lxm"] = nsServer + "getSession" }},
		{"without a method", func(c map[string]any) { delete(c, "lxm") }},
		{"expired", func(c map[string]any) { c["iat"], c["exp"] = time.Now().Unix()-600, time.Now().Unix()-300 }},
		{"from another did", func(c map[string]any) { c["iss"] = "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa" }},
		{"with a service in iss", func(c map[string]any) { c["iss"] = c["iss"].(string) + "#atproto_pds" }},
	} {
		r.serviceAuth("sa", ms, c.change)
		create("service auth "+c.name, "Bearer ${sa}")
	}
	r.serviceAuth("sa", ms, nil)
	res := create("create the account", "Bearer ${sa}")
	res.Save("mover.access", "body.accessJwt").Save("mover.refresh", "body.refreshJwt")
	if !res.ran || r.vars[0]["mover.access"] == "" || r.vars[1]["mover.access"] == "" {
		r.skip("the rest of migration", "createAccount did not succeed on both servers")
		return
	}
	r.NoEvents("after createAccount")
	status := func(step string) {
		r.Do(step, Req{NSID: nsServer + "checkAccountStatus", Auth: "mover", Want: -1})
	}
	status("status before import")
	r.Do("repo status before import", Req{NSID: nsSync + "getRepoStatus", Query: "did=${mover.did}", Want: -1})
	r.Do("activate before the DID document points here", Req{NSID: nsServer + "activateAccount", Method: "POST", Auth: "mover", Want: -1})

	sum := sha256.Sum256([]byte("hello"))
	blob := cidString(append([]byte{0x01, 0x55, 0x12, 0x20}, sum[:]...))
	recs := map[string]any{
		bottomKey(post + "/3kaaaaaaaaa"): rec("moved"),
		bottomKey(note + "/b"):           jsonBody("$type", note, "b", jsonBody("$type", "blob", "ref", jsonBody("$link", blob), "mimeType", "text/plain", "size", json.Number("5"))),
	}
	good := func(m *mover) []byte { return m.repoCAR(recs, nil) }
	imp := func(step string, build func(m *mover) []byte) { r.importCAR(step, "mover", ms, build) }
	imp("import: not a CAR", func(*mover) []byte { return []byte("junk") })
	imp("import: truncated", func(m *mover) []byte { b := good(m); return b[:len(b)-10] })
	imp("import: no root", func(*mover) []byte { return newCAR().buf })
	imp("import: two roots", func(m *mover) []byte {
		raw, _ := cidOf(cborMust("x"))
		return newCAR(raw, raw).buf
	})
	imp("import: root missing", func(m *mover) []byte { raw, _ := cidOf(cborMust("x")); return newCAR(raw).buf })
	// A server may accept these, so each gets an account of its own.
	for _, c := range []struct {
		step  string
		build func(m *mover) []byte
	}{
		{"import: another did", func(m *mover) []byte {
			return m.repoCAR(recs, func(c map[string]any) { c["did"] = "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa" })
		}},
		{"import: version 2", func(m *mover) []byte {
			return m.repoCAR(recs, func(c map[string]any) { c["version"] = json.Number("2") })
		}},
		{"import: signed by another key", func(m *mover) []byte {
			other := *m
			other.key = wire.NewKey()
			return other.repoCAR(recs, nil)
		}},
		{"import: no records", func(m *mover) []byte { return m.repoCAR(nil, nil) }},
	} {
		if ms, ok := r.arrive("temp"); ok {
			r.importCAR(c.step, "temp", ms, c.build)
			r.Do("status after "+c.step, Req{NSID: nsServer + "checkAccountStatus", Auth: "temp", Want: -1})
		}
	}
	imp("import", good)
	r.NoEvents("after import")
	status("status after import")
	r.Do("missing blobs", Req{NSID: nsRepo + "listMissingBlobs", Auth: "mover", Want: -1})
	r.Do("upload the blob", Req{NSID: nsRepo + "uploadBlob", Auth: "mover", Bytes: []byte("hello"), CT: "text/plain", Want: -1})
	r.Do("missing blobs after the upload", Req{NSID: nsRepo + "listMissingBlobs", Auth: "mover", Want: -1})
	status("status after the blob")

	creds := r.Do("recommended credentials", Req{NSID: nsIdentity + "getRecommendedDidCredentials", Auth: "mover"})
	for i, m := range ms {
		rc, ok := creds.resp[i].Body.(map[string]any)
		if !ok {
			r.skip("submit the operation", "no recommended credentials")
			return
		}
		op := map[string]any{"type": "plc_operation", "prev": m.lastCID}
		for _, k := range []string{"alsoKnownAs", "verificationMethods", "services", "rotationKeys"} {
			op[k] = rc[k]
		}
		r.vars[i]["op"] = render(m.sign(op))
		r.env.forgetKey(m.did)
	}
	r.Do("submit the operation", Req{NSID: nsIdentity + "submitPlcOperation", Auth: "mover", Body: `{"operation":${op}}`, Want: -1})
	r.PLC("identity after moving", "${mover.did}")
	r.Events("after the operation")
	status("status before activation")
	r.Do("activate", Req{NSID: nsServer + "activateAccount", Method: "POST", Auth: "mover", Want: -1})
	r.Events("after activation")
	status("status after activation")
	r.Do("the repo", Req{NSID: nsSync + "getRepo", Query: "did=${mover.did}", Want: -1})
	imp("import the same repo again", good)
	r.Account("alice")
	r.serviceAuth("sa", ms, nil)
	r.Do("createAccount for a did that is here already", Req{NSID: nsServer + "createAccount", Auth: "Bearer ${sa}", JSON: jsonBody("did", "${mover.did}", "handle", "again-${alice.handle}", "email", "again-${alice.email}", "password", "hunter22222"), Want: -1})
}

// DoBytes is Do with a different raw body for each server.
func (r *Run) DoBytes(step string, q Req, bodies [2]string) *Result {
	for i := range bodies {
		r.vars[i]["(body)"] = bodies[i]
	}
	q.Body = "${(body)}"
	res := r.Do(step, q)
	for i := range res.resp {
		delete(r.vars[i], "(body)")
	}
	return res
}

// ---- OAuth

type oauthClient struct {
	key      *wire.Key
	id       string
	redirect string
	verifier string
	jars     [2]map[string]string
}

func (r *Run) newClient(scope string) *oauthClient {
	c := &oauthClient{key: wire.NewKey(), redirect: "http://127.0.0.1:8765/", verifier: strings.ToLower(rand.Text() + rand.Text()), jars: [2]map[string]string{{}, {}}}
	c.id = "http://localhost?" + url.Values{"redirect_uri": {"http://127.0.0.1/"}, "scope": {scope}}.Encode()
	return c
}

func s256(s string) string {
	h := sha256.Sum256([]byte(s))
	return base64.RawURLEncoding.EncodeToString(h[:])
}

// proof makes a DPoP header for each server.
func (r *Run) proof(c *oauthClient, method, path, token string, change func(map[string]any)) map[string][2]string {
	var out [2]string
	for i, s := range r.env.sides {
		claims := map[string]any{"jti": rand.Text(), "htm": method, "htu": "https://" + s.Host + path, "iat": time.Now().Unix()}
		if n := r.vars[i]["dpop.nonce"]; n != "" {
			claims["nonce"] = n
		}
		if token != "" {
			claims["ath"] = s256(r.vars[i][token])
		}
		if change != nil {
			change(claims)
		}
		out[i] = c.key.SignJWT(map[string]any{"typ": "dpop+jwt", "jwk": c.key.JWK()}, claims)
	}
	return map[string][2]string{"Dpop": out}
}

func (r *Run) oauthPost(step string, c *oauthClient, ep string, form url.Values, change func(map[string]any)) *Result {
	r.FreshIP() // cocoon limits each address
	path := "/oauth/" + ep
	q := Req{Path: path, Method: "POST", Body: formBody(form), CT: "application/x-www-form-urlencoded", Want: -1}
	if c != nil {
		q.Both = r.proof(c, "POST", path, "", change)
	}
	res := r.Do(step, q)
	res.Save("dpop.nonce", "headers.dpop-nonce")
	return res
}

// formBody encodes a form, leaving ${variables} readable.
func formBody(v url.Values) string {
	var parts []string
	for _, k := range sortedKeys(v) {
		for _, x := range v[k] {
			parts = append(parts, url.QueryEscape(k)+"="+strings.NewReplacer("%24%7B", "${", "%7D", "}", "%3A", ":").Replace(url.QueryEscape(x)))
		}
	}
	return strings.Join(parts, "&")
}

func (c *oauthClient) par(scope string) url.Values {
	return url.Values{"client_id": {c.id}, "redirect_uri": {c.redirect}, "response_type": {"code"}, "scope": {scope}, "state": {"st"},
		"code_challenge": {s256(c.verifier)}, "code_challenge_method": {"S256"}}
}

// authorize signs alice in on each server's own pages and approves. The pages
// are not part of the API; the redirect back to the client is.
func (r *Run) authorize(step string, c *oauthClient, account string, accept bool) {
	var trees [2]any
	var locs [2]string
	for i, s := range r.env.sides {
		loc, err := r.browser(i, s, c, account, accept)
		if err != nil {
			r.skip(step, fmt.Sprintf("server %s: %v", s.Name, err))
			return
		}
		u, err := url.Parse(loc)
		if err != nil {
			r.harnessError(step, "%v", err)
			return
		}
		locs[i] = loc
		q := map[string]any{}
		vals := u.Query()
		if len(vals) == 0 {
			vals, _ = url.ParseQuery(u.Fragment)
		}
		for k, v := range vals {
			q[k] = strings.Join(v, ",")
		}
		r.vars[i]["code"] = vals.Get("code")
		trees[i] = r.norm[i].value(step, "", map[string]any{"to": u.Scheme + "://" + u.Host + u.Path, "params": q, "inFragment": u.Fragment != ""})
	}
	r.record(step, "GET /oauth/authorize", 302, 302, r.pairs.diff(trees[0], trees[1]), "redirect to the client: "+clip(locs[0], 200))
}

func (r *Run) browser(i int, s *Side, c *oauthClient, account string, accept bool) (string, error) {
	jar, v := c.jars[i], r.vars[i]
	do := func(method, target, ct, body string, h map[string]string) *response {
		hdr := http.Header{"X-Forwarded-For": {r.freshIP()}, "X-Forwarded-Proto": {"https"}, "User-Agent": {"Mozilla/5.0"}}
		for k, x := range h {
			hdr.Set(k, x)
		}
		if ct != "" {
			hdr.Set("Content-Type", ct)
		}
		var cs []string
		for _, k := range sortedKeys(jar) {
			cs = append(cs, k+"="+jar[k])
		}
		if cs != nil {
			hdr.Set("Cookie", strings.Join(cs, "; "))
		}
		resp := s.send(method, target, hdr, []byte(body), body != "")
		if resp.Err == nil {
			for _, sc := range resp.Headers.Values("Set-Cookie") {
				k, x, _ := strings.Cut(strings.SplitN(sc, ";", 2)[0], "=")
				jar[k] = x
			}
		}
		return resp
	}
	nav := map[string]string{"Sec-Fetch-Mode": "navigate", "Sec-Fetch-Dest": "document", "Sec-Fetch-Site": "cross-site", "Accept": "text/html"}
	origin := "https://" + s.Host
	query := url.Values{"client_id": {c.id}, "request_uri": {v["request_uri"]}}.Encode()
	page := do("GET", "/oauth/authorize?"+query, "", "", nav)
	if page.Err != nil {
		return "", page.Err
	}
	if s.Kind == "ref" {
		if page.Status != 200 {
			return "", fmt.Errorf("authorize page: %d %s", page.Status, clip(string(page.Raw), 300))
		}
		ref := origin + "/oauth/authorize?" + query
		api := func(ep, bearer string, body any) (map[string]any, error) {
			h := map[string]string{"Referer": ref, "Origin": origin, "Sec-Fetch-Mode": "same-origin", "Sec-Fetch-Site": "same-origin", "Sec-Fetch-Dest": "empty", "X-Csrf-Token": jar["csrf-token"]}
			if bearer != "" {
				h["Authorization"] = "Bearer " + bearer
			}
			b, _ := json.Marshal(body)
			resp := do("POST", "/@atproto/oauth-provider/~api"+ep, "application/json", string(b), h)
			var m map[string]any
			if resp.Err != nil || resp.Status != 200 || json.Unmarshal(resp.Raw, &m) != nil {
				return nil, fmt.Errorf("%s: %d %s %v", ep, resp.Status, clip(string(resp.Raw), 300), resp.Err)
			}
			return m, nil
		}
		var out map[string]any
		var err error
		if accept {
			in, err := api("/sign-in", "", map[string]any{"locale": "en", "identifier": v[account+".handle"], "password": v[account+".password"], "remember": true})
			if err != nil {
				return "", err
			}
			tok, _ := in["ephemeralToken"].(string)
			if out, err = api("/consent", tok, map[string]any{"did": v[account+".did"]}); err != nil {
				return "", err
			}
		} else if out, err = api("/reject", "", map[string]any{}); err != nil {
			return "", err
		}
		next, _ := out["url"].(string)
		u, err := url.Parse(next)
		if err != nil || next == "" {
			return "", fmt.Errorf("no url in %v", out)
		}
		nav["Sec-Fetch-Site"], nav["Referer"] = "same-origin", ref
		resp := do("GET", u.RequestURI(), "", "", nav)
		return resp.Headers.Get("Location"), resp.Err
	}
	form := "application/x-www-form-urlencoded"
	if loc := page.Headers.Get("Location"); page.Status == 303 && strings.HasPrefix(loc, "/account/signin") {
		in := do("POST", "/account/signin", form, url.Values{"username": {v[account+".handle"]}, "password": {v[account+".password"]}, "query_params": {query}}.Encode(), map[string]string{"Origin": origin})
		if in.Status != 303 {
			return "", fmt.Errorf("sign in: %d %s", in.Status, clip(string(in.Raw), 300))
		}
		page = do("GET", in.Headers.Get("Location"), "", "", nav)
	}
	if page.Status != 200 {
		return "", fmt.Errorf("consent page: %d %s", page.Status, clip(string(page.Raw), 300))
	}
	answer := map[bool]string{true: "accept", false: "reject"}[accept]
	out := do("POST", "/oauth/authorize", form, url.Values{"request_uri": {v["request_uri"]}, "did": {v[account+".did"]}, "accept_or_reject": {answer}}.Encode(), map[string]string{"Origin": origin})
	return out.Headers.Get("Location"), out.Err
}

// login runs a whole authorization and defines ${as} and ${as:refresh}.
func (r *Run) login(step, as, scope string) *oauthClient {
	c := r.newClient(scope)
	r.oauthPost(step+": first nonce", c, "par", c.par(scope), nil)
	r.oauthPost(step+": PAR", c, "par", c.par(scope), nil).Save("request_uri", "body.request_uri")
	r.authorize(step+": authorize", c, "alice", true)
	r.oauthPost(step+": token", c, "token", url.Values{"grant_type": {"authorization_code"}, "client_id": {c.id}, "redirect_uri": {c.redirect},
		"code": {"${code}"}, "code_verifier": {c.verifier}}, nil).Save(as, "body.access_token").Save(as+":refresh", "body.refresh_token")
	return c
}

// dpop sends an XRPC request with an OAuth access token.
func (r *Run) dpop(step string, c *oauthClient, token string, q Req, change func(map[string]any)) *Result {
	method := q.Method
	if method == "" {
		if method = "GET"; q.JSON != nil || q.Bytes != nil || q.Body != "" {
			method = "POST"
		}
	}
	q.Method, q.Auth, q.Want = method, "DPoP ${"+token+"}", -1
	q.Both = r.proof(c, method, "/xrpc/"+q.NSID, token, change)
	res := r.Do(step, q)
	res.Save("dpop.nonce", "headers.dpop-nonce")
	return res
}

func oauth(r *Run) {
	r.Account("alice")
	seedRepo(r)
	const scope = "atproto transition:generic transition:chat.bsky transition:email"
	c := r.newClient(scope)
	without := func(v url.Values, k string) url.Values {
		out := url.Values{}
		for x, y := range v {
			if x != k {
				out[x] = y
			}
		}
		return out
	}
	with := func(v url.Values, k, x string) url.Values { out := without(v, k); out.Set(k, x); return out }
	r.oauthPost("PAR without a proof", nil, "par", c.par(scope), nil)
	r.oauthPost("PAR without a nonce", c, "par", c.par(scope), nil)
	for _, k := range []string{"client_id", "redirect_uri", "response_type", "scope", "state", "code_challenge", "code_challenge_method"} {
		r.oauthPost("PAR without "+k, c, "par", without(c.par(scope), k), nil)
	}
	for _, x := range [][2]string{{"client_id", "nope"}, {"client_id", "https://nobody.nx.zz/c.json"}, {"redirect_uri", "https://elsewhere.zz/"}, {"response_type", "token"},
		{"scope", "openid"}, {"scope", "atproto unknown:thing"}, {"scope", ""}, {"code_challenge_method", "plain"}, {"code_challenge", "short"}, {"response_mode", "fragment"},
		{"response_mode", "nope"}, {"prompt", "nope"}, {"prompt", "login"}, {"login_hint", "${alice.handle}"}, {"login_hint", "nope"}, {"extra", "1"}, {"request", "x"}, {"request_uri", "x"}} {
		r.oauthPost("PAR with "+x[0]+" "+x[1], c, "par", with(c.par(scope), x[0], x[1]), nil)
	}
	r.oauthPost("PAR with a stale proof", c, "par", c.par(scope), func(m map[string]any) { m["iat"] = time.Now().Unix() - 3600 })
	r.oauthPost("PAR with a wrong htu", c, "par", c.par(scope), func(m map[string]any) { m["htu"] = "https://elsewhere.zz/oauth/par" })
	r.oauthPost("PAR with a wrong htm", c, "par", c.par(scope), func(m map[string]any) { m["htm"] = "GET" })
	r.oauthPost("PAR with a wrong nonce", c, "par", c.par(scope), func(m map[string]any) { m["nonce"] = "nope" })
	r.Do("PAR as JSON", Req{Path: "/oauth/par", JSON: jsonBody("client_id", c.id), Want: -1})
	r.Do("PAR by GET", Req{Path: "/oauth/par", Want: -1})

	r.oauthPost("PAR to reject", c, "par", c.par(scope), nil).Save("request_uri", "body.request_uri")
	r.authorize("reject", c, "alice", false)

	full := r.login("login", "at", scope)
	token := func(step string, kv ...string) *Result {
		v := url.Values{"client_id": {full.id}}
		for i := 0; i < len(kv); i += 2 {
			v.Set(kv[i], kv[i+1])
		}
		return r.oauthPost(step, full, "token", v, nil)
	}
	token("use the code twice", "grant_type", "authorization_code", "redirect_uri", full.redirect, "code", "${code}", "code_verifier", full.verifier)
	r.dpop("the token after its code was reused", full, "at", Req{NSID: nsServer + "getSession"}, nil)
	full = r.login("second login", "at", scope)
	r.dpop("session", full, "at", Req{NSID: nsServer + "getSession"}, nil)
	r.dpop("wrong ath", full, "at", Req{NSID: nsServer + "getSession"}, func(m map[string]any) { m["ath"] = "x" })
	r.dpop("no nonce", full, "at", Req{NSID: nsServer + "getSession"}, func(m map[string]any) { delete(m, "nonce") })
	r.dpop("wrong htu", full, "at", Req{NSID: nsServer + "getSession"}, func(m map[string]any) { m["htu"] = "https://elsewhere.zz/" })
	r.dpop("another key's proof", r.newClient(scope), "at", Req{NSID: nsServer + "getSession"}, nil)
	r.Do("as a bearer token", Req{NSID: nsServer + "getSession", Auth: "Bearer ${at}", Want: -1})
	r.Do("without a proof", Req{NSID: nsServer + "getSession", Auth: "DPoP ${at}", Want: -1})
	r.everyMethod("full access", full, "at")
	token("unknown grant type", "grant_type", "password")
	token("no grant type")
	token("unknown code", "grant_type", "authorization_code", "redirect_uri", full.redirect, "code", "cod-nope", "code_verifier", full.verifier)
	token("unknown refresh token", "grant_type", "refresh_token", "refresh_token", "ref-nope")
	r.Set("old", "${at:refresh}")
	token("refresh", "grant_type", "refresh_token", "refresh_token", "${at:refresh}").Save("at2", "body.access_token").Save("ref2", "body.refresh_token")
	r.dpop("session with the new token", full, "at2", Req{NSID: nsServer + "getSession"}, nil)
	token("refresh with the old token", "grant_type", "refresh_token", "refresh_token", "${old}")
	r.dpop("session after reuse", full, "at2", Req{NSID: nsServer + "getSession"}, nil)
	ended := r.login("login to end", "at5", "atproto")
	r.dpop("deleteSession with an OAuth token", ended, "at5", Req{NSID: nsServer + "deleteSession", Method: "POST"}, nil)
	r.dpop("session after deleteSession", ended, "at5", Req{NSID: nsServer + "getSession"}, nil)

	last := r.login("third login", "at3", "atproto")
	r.everyMethod("atproto scope only", last, "at3")
	r.oauthPost("revoke", last, "revoke", url.Values{"client_id": {last.id}, "token": {"${at3:refresh}"}}, nil)
	r.dpop("session after revoking", last, "at3", Req{NSID: nsServer + "getSession"}, nil)
	r.oauthPost("revoke an unknown token", last, "revoke", url.Values{"client_id": {last.id}, "token": {"nope"}}, nil)

	granular := r.login("granular login", "at4", "atproto repo:"+post+"?action=create blob:image/* rpc:app.bsky.feed.getTimeline?aud=* account:email")
	r.everyMethod("granular scopes", granular, "at4")
}

// everyMethod calls each signed-in method once, to compare which a scope
// allows and how a refusal looks.
func (r *Run) everyMethod(prefix string, c *oauthClient, token string) {
	for _, q := range []Req{
		{NSID: nsServer + "getSession"}, {NSID: nsServer + "checkAccountStatus"}, {NSID: "app.bsky.actor.getPreferences"},
		{NSID: "app.bsky.actor.putPreferences", JSON: jsonBody("preferences", []any{})},
		{NSID: nsRepo + "createRecord", JSON: jsonBody("repo", "${alice.did}", "collection", post, "rkey", r.key(), "record", rec("x"))},
		{NSID: nsRepo + "createRecord", JSON: jsonBody("repo", "${alice.did}", "collection", note, "rkey", r.key(), "record", jsonBody("$type", note))},
		{NSID: nsRepo + "putRecord", JSON: jsonBody("repo", "${alice.did}", "collection", post, "rkey", "3kaaaaaaaaa2b", "record", rec("put"))},
		{NSID: nsRepo + "deleteRecord", JSON: jsonBody("repo", "${alice.did}", "collection", post, "rkey", "3kaaaaaaaaa2b")},
		{NSID: nsRepo + "applyWrites", JSON: jsonBody("repo", "${alice.did}", "writes", []any{create(post, r.key(), rec("w"))})},
		{NSID: nsRepo + "uploadBlob", Bytes: png, CT: "image/png"}, {NSID: nsRepo + "uploadBlob", Bytes: []byte("text"), CT: "text/plain"},
		{NSID: nsRepo + "listMissingBlobs"}, {NSID: nsRepo + "importRepo", Bytes: []byte("junk"), CT: "application/vnd.ipld.car"},
		{NSID: nsServer + "getServiceAuth", Query: "aud=did:web:appview.zz&lxm=app.bsky.feed.getTimeline"},
		{NSID: nsServer + "getServiceAuth", Query: "aud=did:web:appview.zz"},
		{NSID: nsServer + "getServiceAuth", Query: "aud=did:web:chat.zz&lxm=chat.bsky.convo.listConvos"},
		{NSID: "app.bsky.feed.getTimeline"}, {NSID: "app.bsky.feed.getLikes"}, {NSID: "chat.bsky.convo.listConvos", Headers: map[string]string{"Atproto-Proxy": "did:web:chat.${zone}#bsky_chat"}},
		{NSID: nsIdentity + "getRecommendedDidCredentials"}, {NSID: nsIdentity + "updateHandle", JSON: jsonBody("handle", "${alice.handle}")},
		{NSID: nsIdentity + "signPlcOperation", JSON: jsonBody()}, {NSID: nsIdentity + "requestPlcOperationSignature", Method: "POST"},
		{NSID: nsServer + "requestEmailUpdate", Method: "POST"}, {NSID: nsServer + "updateEmail", JSON: jsonBody("email", "${alice.email}")},
		{NSID: nsServer + "requestEmailConfirmation", Method: "POST"}, {NSID: nsServer + "confirmEmail", JSON: jsonBody("email", "${alice.email}", "token", "AAAAA-AAAAA")},
		{NSID: nsServer + "requestAccountDelete", Method: "POST"}, {NSID: nsServer + "refreshSession", Method: "POST"},
		{NSID: nsServer + "activateAccount", Method: "POST"}, {NSID: nsSpace + "listSpaces"},
		{NSID: nsServer + "listAppPasswords"}, {NSID: nsServer + "createAppPassword", JSON: jsonBody("name", "by oauth")},
		{NSID: nsServer + "revokeAppPassword", JSON: jsonBody("name", "by oauth")},
		{NSID: nsServer + "getAccountInviteCodes"}, {NSID: "com.atproto.temp.checkSignupQueue"},
		{NSID: nsRepo + "getRecord", Query: "repo=${alice.did}&collection=" + post + "&rkey=3kaaaaaaaaa2c"},
		{NSID: nsAdmin + "getSubjectStatus", Query: "did=${alice.did}"},
	} {
		r.dpop(prefix+": "+q.NSID, c, token, q, nil)
	}
}

// ---- Spaces

func spaces(r *Run) {
	for _, n := range []string{"alice", "bob", "carol"} {
		r.Account(n)
	}
	key := wire.NewKey()
	r.Set("credKey", "did:key:"+key.Multikey())
	do := func(step, auth, method string, kv ...any) *Result {
		return r.Do(step, Req{NSID: nsSpace + method, Auth: auth, JSON: jsonBody(kv...), Want: -1})
	}
	get := func(step, auth, method, query string) *Result {
		return r.Do(step, Req{NSID: nsSpace + method, Auth: auth, Query: query, Want: -1})
	}
	policy := func(kv ...any) map[string]any {
		return jsonBody(append([]any{"$type", "com.atproto.memberspace.policy"}, kv...)...)
	}
	do("create", "alice", "createSpace", "spaceType", spaceType, "skey", "main", "policy", policy()).Save("space", "body.space")
	do("create it again", "alice", "createSpace", "spaceType", spaceType, "skey", "main", "policy", policy())
	do("create a personal space", "alice", "createSpace", "spaceType", spaceType, "skey", "mine", "policy", jsonBody("$type", "com.atproto.personalspace.policy"))
	do("create a managed space", "alice", "createSpace", "spaceType", spaceType, "skey", "managed", "policy", jsonBody("$type", "com.atproto.managedspace.policy", "managingApp", "did:web:appview.zz#x"))
	do("create with an unknown policy", "alice", "createSpace", "spaceType", spaceType, "skey", "odd", "policy", jsonBody("$type", "com.example.policy"))
	do("create a public space", "alice", "createSpace", "spaceType", spaceType, "skey", "public", "policy", policy("publicRead", true)).Save("public", "body.space")
	get("get", "alice", "getSpace", "space=${space}")
	get("get as a stranger", "carol", "getSpace", "space=${space}")
	get("list spaces", "alice", "listSpaces", "")
	get("list spaces, page 1", "alice", "listSpaces", "limit=1").Save("c", "body.cursor")
	get("list spaces, page 2", "alice", "listSpaces", "limit=1&cursor=${c:q}")
	member := func(step, who string, read, write bool) {
		r.Do(step, Req{NSID: "com.atproto.memberspace.putMembers", Auth: "alice", Want: -1, JSON: jsonBody("space", "${space}", "members", []any{jsonBody("did", "${"+who+".did}", "read", read, "write", write)})})
	}
	member("add bob", "bob", true, true)
	member("add bob again", "bob", true, true)
	r.Do("list members", Req{NSID: "com.atproto.memberspace.listMembers", Auth: "alice", Query: "space=${space}"})
	r.Do("list members as bob", Req{NSID: "com.atproto.memberspace.listMembers", Auth: "bob", Query: "space=${space}", Want: -1})
	rec := func(n int) map[string]any { return jsonBody("$type", note, "n", n) }
	for i, k := range []string{"a", "b", "c"} {
		do("write "+k, "bob", "createRecord", "space", "${space}", "repo", "${bob.did}", "collection", note, "rkey", k, "record", rec(i)).Same("body.cid").Save("cid."+k, "body.cid")
	}
	do("write at a taken rkey", "bob", "createRecord", "space", "${space}", "repo", "${bob.did}", "collection", note, "rkey", "a", "record", rec(9))
	do("put", "bob", "putRecord", "space", "${space}", "repo", "${bob.did}", "collection", note, "rkey", "a", "record", rec(10))
	do("put the same", "bob", "putRecord", "space", "${space}", "repo", "${bob.did}", "collection", note, "rkey", "a", "record", rec(10))
	do("delete", "bob", "deleteRecord", "space", "${space}", "repo", "${bob.did}", "collection", note, "rkey", "b")
	do("delete again", "bob", "deleteRecord", "space", "${space}", "repo", "${bob.did}", "collection", note, "rkey", "b")
	do("write to someone else's repo", "bob", "createRecord", "space", "${space}", "repo", "${alice.did}", "collection", note, "record", rec(1))
	do("write as a stranger", "carol", "createRecord", "space", "${space}", "repo", "${carol.did}", "collection", note, "rkey", "x", "record", rec(1))
	op := func(kind string, kv ...any) any {
		return jsonBody(append([]any{"$type", nsSpace + "applyWrites#" + kind, "collection", note}, kv...)...)
	}
	do("apply writes", "bob", "applyWrites", "space", "${space}", "repo", "${bob.did}", "writes", []any{op("create", "rkey", "d", "value", rec(4)), op("update", "rkey", "c", "value", rec(5)), op("delete", "rkey", "a")})
	do("apply no writes", "bob", "applyWrites", "space", "${space}", "repo", "${bob.did}", "writes", []any{})
	do("update a missing record", "bob", "applyWrites", "space", "${space}", "repo", "${bob.did}", "writes", []any{op("update", "rkey", "zz", "value", rec(1))})
	q := "space=${space}&repo=${bob.did}"
	get("list records", "bob", "listRecords", q)
	get("list records without values", "bob", "listRecords", q+"&excludeValues=true")
	get("list records, page 1", "bob", "listRecords", q+"&limit=1").Save("lc", "body.cursor")
	get("list records, page 2", "bob", "listRecords", q+"&limit=1&cursor=${lc:q}")
	get("list ops", "bob", "listRepoOps", q)
	get("list ops, page 1", "bob", "listRepoOps", q+"&limit=2").Save("oc", "body.cursor")
	get("list ops, page 2", "bob", "listRepoOps", q+"&limit=2&cursor=${oc:q}")
	get("list ops since long ago", "bob", "listRepoOps", q+"&since=3kaaaaaaaaa2a")
	get("latest commit", "bob", "getLatestCommit", q)
	get("archive", "bob", "getRepo", q)
	get("a repo with nothing in it", "alice", "getLatestCommit", "space=${space}&repo=${alice.did}")
	get("someone else's repo with a session", "alice", "listRecords", q)
	r.Events("signups, and nothing for the writes to spaces")

	get("delegation token", "bob", "getDelegationToken", "space=${space}").Save("dt", "body.token")
	auth := func(step string, kv ...any) *Result {
		return do(step, "", "authorizeSpaceSync", append([]any{"credentialKey", "${credKey}"}, kv...)...)
	}
	auth("authorize without a delegation token", "space", "${space}")
	auth("authorize with a malformed delegation token", "space", "${space}", "delegationToken", "nope")
	auth("authorize for another space", "space", "${public}", "delegationToken", "${dt}")
	// A refused request uses up the token, so the next one needs another.
	auth("authorize with a token already refused", "space", "${space}", "delegationToken", "${dt}")
	get("another delegation token", "bob", "getDelegationToken", "space=${space}").Save("dt", "body.token")
	auth("authorize", "space", "${space}", "delegationToken", "${dt}").Save("cred", "body.credential")
	auth("authorize twice with one token", "space", "${space}", "delegationToken", "${dt}")
	auth("authorize a public space without a token", "space", "${public}")
	get("delegation token for a stranger", "carol", "getDelegationToken", "space=${space}").Save("dtc", "body.token")
	auth("authorize a stranger", "space", "${space}", "delegationToken", "${dtc}")
	noMAC := false
	with := func(step, method, query, aud string, breakSig bool) {
		mac := newMACRequest(r, method, "bob")
		if noMAC {
			mac = nil
		}
		const params = `("authorization" "atproto-space-audience");tag="atproto-space-credential"`
		h := map[string][2]string{"Authorization": {}, "Atproto-Space-Audience": {}, "Signature-Input": {"sig=" + params, "sig=" + params}, "Signature": {}}
		for i := range r.env.sides {
			az := "Atproto-Space-Credential " + r.vars[i]["cred"]
			a, err := r.expand(i, aud)
			if err != nil || r.vars[i]["cred"] == "" {
				r.skip(step, "no credential")
				return
			}
			base := "\"authorization\": " + az + "\n\"atproto-space-audience\": " + a + "\n\"@signature-params\": " + params
			if breakSig {
				base += "x"
			}
			set := func(k, v string) { x := h[k]; x[i] = v; h[k] = x }
			set("Authorization", az)
			set("Atproto-Space-Audience", a)
			if mac != nil {
				set("Accept-Signature", mac.accept[i])
			}
			set("Signature", "sig=:"+base64.StdEncoding.EncodeToString(key.Sign([]byte(base)))+":")
		}
		if mac == nil {
			delete(h, "Accept-Signature")
		}
		mac.check(r.Do(step, Req{NSID: nsSpace + method, Query: query, Both: h, Want: -1}))
	}
	for _, m := range []string{"listRecords", "listRepoOps", "getLatestCommit", "getRepo", "listBlobs"} {
		with("credential: "+m, m, q, "${bob.did}", false)
	}
	with("credential: getRecord", "getRecord", q+"&collection="+note+"&rkey=d", "${bob.did}", false)
	with("credential: writers", "listWriters", "space=${space}", "${alice.did}", false)
	with("credential: wrong audience", "listRecords", q, "${alice.did}", false)
	with("credential: bad signature", "listRecords", q, "${bob.did}", true)
	with("credential: another space", "listRecords", "space=${public}&repo=${bob.did}", "${bob.did}", false)
	noMAC = true
	with("credential: getRepo without asking for a MAC", "getRepo", q, "${bob.did}", false)
	noMAC = false
	r.Do("credential without a signature", Req{NSID: nsSpace + "listRecords", Query: q, Auth: "Atproto-Space-Credential ${cred}", Want: -1})
	r.Do("credential as a bearer token", Req{NSID: nsSpace + "listRecords", Query: q, Auth: "Bearer ${cred}", Want: -1})

	do("remove a writer", "alice", "removeWriter", "space", "${space}", "repo", "${bob.did}")
	with("credential: writers after removal", "listWriters", "space=${space}", "${alice.did}", false)
	r.Do("remove a member", Req{NSID: "com.atproto.memberspace.removeMembers", Auth: "alice", Want: -1, JSON: jsonBody("space", "${space}", "dids", []any{"${bob.did}"})})
	r.Do("remove a member again", Req{NSID: "com.atproto.memberspace.removeMembers", Auth: "alice", Want: -1, JSON: jsonBody("space", "${space}", "dids", []any{"${bob.did}"})})
	get("export meta", "alice", "exportSpaceMeta", "space=${space}")
	do("update policy", "alice", "updateSpace", "space", "${space}", "policy", policy("publicRead", true))
	get("get after the update", "alice", "getSpace", "space=${space}")
	do("clear records", "bob", "clearRecords", "space", "${space}", "repo", "${bob.did}")
	get("list after clearing", "bob", "listRecords", q)
	get("ops after clearing", "bob", "listRepoOps", q)
	do("delete as a stranger", "carol", "deleteSpace", "space", "${space}")
	do("delete the space", "alice", "deleteSpace", "space", "${space}")
	do("delete the space again", "alice", "deleteSpace", "space", "${space}")
	get("get a deleted space", "alice", "getSpace", "space=${space}")
	auth("authorize a deleted space", "space", "${space}")
	with("credential: a deleted space", "listRecords", q, "${bob.did}", false)
	do("write to a deleted space", "bob", "createRecord", "space", "${space}", "repo", "${bob.did}", "collection", note, "record", rec(1))
	do("create a deleted space again", "alice", "createSpace", "spaceType", spaceType, "skey", "main", "policy", policy())
	get("list spaces at the end", "alice", "listSpaces", "")
}
