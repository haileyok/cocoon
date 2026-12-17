package main

import (
	"encoding/json"
	"maps"
	"net/url"
	"slices"
	"strings"
)

// endpoint is one method with a request that the reference accepts. The
// generated cases vary one thing about that request at a time, using the
// method's lexicon.
type endpoint struct {
	nsid  string
	auth  string            // "" none, "user", "refresh" or "admin"
	query map[string]string // a valid query; values may hold ${variables}
	body  map[string]any    // a valid JSON body
	raw   func(*Run) ([]byte, string)
	// setup runs once per account, after "alice" (and "bob") exist.
	setup  func(*Run)
	others string // see Req.Others
	// each makes a new account, and runs setup, before every case.
	each bool
	// status is what the reference answers to the valid request, if not 200.
	status int
	// errorOnly says why no valid request is in the table; a scenario elsewhere
	// covers success.
	errorOnly string
}

func (e endpoint) req(r *Run) Req {
	q := Req{NSID: e.nsid, Want: -1, Method: "GET", Others: e.others}
	if r.lex.isProcedure(e.nsid) {
		q.Method = "POST"
	}
	switch e.auth {
	case "user":
		q.Auth = "alice"
	case "refresh":
		q.Auth = "alice:refresh"
	case "admin":
		q.Auth = "admin"
	}
	q.Query = e.queryString("", "")
	if e.body != nil {
		q.JSON = e.body
	}
	if e.raw != nil {
		q.Bytes, q.CT = e.raw(r)
	}
	return q
}

// queryString renders the valid query with one parameter replaced by raw
// text.
func (e endpoint) queryString(name, repl string) string {
	var parts []string
	for _, k := range slices.Sorted(maps.Keys(e.query)) {
		if k != name {
			parts = append(parts, k+"="+escape(e.query[k]))
		}
	}
	if repl != "" {
		parts = append(parts, repl)
	}
	return strings.Join(parts, "&")
}

// caseRun prepares the account for the next case.
func (e endpoint) prepare(r *Run, first bool) {
	if first || e.each {
		r.Account("alice")
		if first {
			r.Account("bob")
		}
		if e.setup != nil {
			e.setup(r)
		}
	}
	r.FreshIP()
}

func (e endpoint) baseline(r *Run) {
	q := e.req(r)
	if q.Want = e.status; e.errorOnly != "" {
		q.Want = -1
	}
	r.Do("valid request", q)
}

// params varies each query parameter and body property in turn.
func (e endpoint) params(r *Run) {
	e.prepare(r, true)
	e.baseline(r)
	do := func(step string, change func(*Req)) {
		e.prepare(r, false)
		q := e.req(r)
		change(&q)
		r.Do(step, q)
	}

	props := r.lex.props(e.nsid, "query")
	for _, name := range slices.Sorted(maps.Keys(props)) {
		prop, _ := props[name].(map[string]any)
		for _, m := range queryMutants(name, escape(e.query[name]), prop) {
			do(m[0], func(q *Req) { q.Query = e.queryString(name, m[1]) })
		}
	}
	do("unknown query param", func(q *Req) { q.Query = e.queryString("", "bogus=1") })

	if e.body == nil {
		return
	}
	props = r.lex.props(e.nsid, "body")
	for _, name := range slices.Sorted(maps.Keys(props)) {
		prop, _ := props[name].(map[string]any)
		_, present := e.body[name]
		for _, m := range bodyMutants(name, present, prop) {
			do("body: "+m.desc, func(q *Req) {
				b := maps.Clone(e.body)
				if _, drop := m.v.(omit); drop {
					delete(b, name)
				} else {
					b[name] = m.v
				}
				q.JSON = b
			})
		}
	}
	do("body: unknown field", func(q *Req) {
		b := maps.Clone(e.body)
		b["bogus"] = 1
		q.JSON = b
	})
}

// transport varies how the request is made: body framing, content types,
// methods and CORS.
func (e endpoint) transport(r *Run) {
	e.prepare(r, true)
	do := func(step string, change func(*Req)) {
		e.prepare(r, false)
		q := e.req(r)
		change(&q)
		r.Do(step, q)
	}
	noBody := func(q *Req) { q.JSON, q.Bytes, q.CT = nil, nil, "" }
	other := "POST"
	if r.lex.isProcedure(e.nsid) {
		other = "GET"
	}
	do("wrong method "+other, func(q *Req) {
		if q.Method = other; other == "GET" {
			noBody(q)
		}
	})
	do("wrong method PUT", func(q *Req) { q.Method = "PUT" })
	do("wrong method DELETE", func(q *Req) { q.Method = "DELETE" })
	if !r.lex.isProcedure(e.nsid) {
		do("HEAD", func(q *Req) { q.Method = "HEAD" })
		do("conditional get", func(q *Req) { q.Headers = map[string]string{"If-None-Match": "*"} })
	}
	do("CORS preflight", func(q *Req) {
		m := q.Method
		noBody(q)
		q.Method, q.Auth = "OPTIONS", ""
		q.Headers = map[string]string{"Origin": "https://app.zz", "Access-Control-Request-Method": m, "Access-Control-Request-Headers": "authorization,content-type,dpop"}
	})
	do("CORS request", func(q *Req) { q.Headers = map[string]string{"Origin": "https://app.zz"} })
	do("accept-encoding gzip", func(q *Req) { q.Headers = map[string]string{"Accept-Encoding": "gzip"} })

	if !r.lex.isProcedure(e.nsid) {
		return
	}
	if e.body == nil && e.raw == nil {
		do("unexpected JSON body", func(q *Req) { q.JSON = map[string]any{"x": 1} })
		do("unexpected empty object", func(q *Req) { q.JSON = map[string]any{} })
		do("unexpected text body", func(q *Req) { q.Body, q.CT = "hello", "text/plain" })
		do("content type without a body", func(q *Req) { q.CT = "application/json" })
		return
	}
	do("no body", noBody)
	do("no body, JSON content type", func(q *Req) { noBody(q); q.CT = "application/json" })
	if e.body == nil {
		return
	}
	text := func(r *Run) string { b, _ := marshal(e.body); return string(b) }
	raw := func(body, ct string) func(*Req) {
		return func(q *Req) { noBody(q); q.Body, q.CT = body, ct }
	}
	do("no content type", raw(text(r), "-"))
	do("content type text/plain", raw(text(r), "text/plain"))
	do("content type form", raw(text(r), "application/x-www-form-urlencoded"))
	do("content type with charset", raw(text(r), "application/json; charset=utf-8"))
	do("content type upper case", raw(text(r), "Application/JSON"))
	do("content type malformed", raw(text(r), "application"))
	do("content type application/cbor", raw(text(r), "application/cbor"))
	do("body is malformed JSON", raw(`{"a":`, "application/json"))
	do("body is an array", raw(`[]`, "application/json"))
	do("body is null", raw(`null`, "application/json"))
	do("body is a string", raw(`"x"`, "application/json"))
	do("body is a number", raw(`5`, "application/json"))
	do("body is an empty object", raw(`{}`, "application/json"))
	do("body has trailing garbage", raw(text(r)+`}`, "application/json"))
	do("body has trailing whitespace", raw(text(r)+" \n", "application/json"))
	do("body has a BOM", raw("\ufeff"+text(r), "application/json"))
	do("body has an invalid escape", raw(`{"a":"\x"}`, "application/json"))
	do("body over the JSON limit", raw(strings.TrimSuffix(text(r), "}")+`,"pad":"`+strings.Repeat("a", 160<<10)+`"}`, "application/json"))
}

// auths varies the credentials.
func (e endpoint) auths(r *Run) {
	e.prepare(r, true)
	do := func(step, auth string) {
		e.prepare(r, false)
		for name, kind := range map[string]string{"expired": "access", "expiredRefresh": "refresh"} {
			r.Forge(name, "alice", kind, func(c map[string]any) { shift(c, -4*3600*24*100) }, nil)
		}
		r.Forge("forged", "alice", "access", nil, otherKey)
		r.Forge("wrongAud", "alice", "access", func(c map[string]any) { c["aud"] = "did:web:elsewhere.zz" }, nil)
		r.Forge("badScope", "alice", "access", func(c map[string]any) { c["scope"] = "com.atproto.nope" }, nil)
		r.Forge("noScope", "alice", "access", func(c map[string]any) { delete(c, "scope") }, nil)
		r.Forge("unknownSub", "alice", "access", func(c map[string]any) { c["sub"] = "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa" }, nil)
		r.Forge("future", "alice", "access", func(c map[string]any) { shift(c, 1800) }, nil)
		q := e.req(r)
		q.Auth = auth
		r.Do(step, q)
	}
	do("no auth", "")
	if e.auth == "" {
		// Public methods must ignore credentials or refuse them, alike.
		do("garbage bearer", "Bearer garbage")
		do("expired token", "Bearer ${expired}")
		do("valid token", "alice")
		do("admin", "admin")
		return
	}
	do("garbage bearer", "Bearer garbage")
	do("bearer without a token", "Bearer ")
	do("unknown scheme", "Token abc")
	do("lower case scheme", "bearer ${alice.access}")
	do("DPoP scheme with a bearer token", "DPoP ${alice.access}")
	do("access token", "alice")
	do("refresh token", "alice:refresh")
	do("expired access token", "Bearer ${expired}")
	do("expired refresh token", "Bearer ${expiredRefresh}")
	do("bad signature", "Bearer ${forged}")
	do("wrong audience", "Bearer ${wrongAud}")
	do("unknown scope", "Bearer ${badScope}")
	do("no scope", "Bearer ${noScope}")
	do("unknown account", "Bearer ${unknownSub}")
	do("issued in the future", "Bearer ${future}")
	do("another account's token", "bob")
	do("admin", "admin")
	do("wrong admin password", "Basic YWRtaW46d3Jvbmc=")
	do("admin with another user name", "Basic cm9vdDpjb25mLWFkbWlu")
	do("malformed basic", "Basic %%%")
}

// shift moves a token's times.
func shift(c map[string]any, seconds int64) {
	for _, k := range []string{"iat", "exp", "nbf"} {
		if n, ok := c[k].(json.Number); ok {
			i, _ := n.Int64()
			c[k] = i + seconds
		}
	}
}

// statuses repeats the valid request with the account deactivated, taken
// down and deleted.
func (e endpoint) statuses(r *Run) {
	for _, st := range []string{"deactivated", "takendown", "deleted"} {
		r.Account("alice")
		r.Account("bob")
		if e.setup != nil {
			e.setup(r)
		}
		r.Become(st, "alice")
		q := e.req(r)
		r.Do(st, q)
		if e.auth == "" && !r.lex.isProcedure(e.nsid) {
			q.Auth = "alice"
			r.Do(st+", as the owner", q)
			q.Auth = "bob"
			r.Do(st+", as another user", q)
			q.Auth = "admin"
			r.Do(st+", as admin", q)
		}
	}
}

// Become puts an account in a state, outside the comparison.
func (r *Run) Become(state, name string) {
	var q Req
	switch state {
	case "deactivated":
		q = Req{NSID: "com.atproto.server.deactivateAccount", Auth: name, JSON: map[string]any{}}
	case "takendown":
		q = Req{NSID: "com.atproto.admin.updateSubjectStatus", Auth: "admin", JSON: takedown("${"+name+".did}", true)}
	case "deleted":
		r.quiet("deletion mail", Req{NSID: "com.atproto.server.requestAccountDelete", Method: "POST", Auth: name})
		r.MailToken("deletion mail", name, "deleteToken")
		q = Req{NSID: "com.atproto.server.deleteAccount", JSON: map[string]any{
			"did": "${" + name + ".did}", "password": "${" + name + ".password}", "token": "${deleteToken}"}}
	}
	r.quiet("make "+name+" "+state, q)
}

func takedown(did string, applied bool) map[string]any {
	td := map[string]any{"applied": applied}
	if applied {
		td["ref"] = "conformance"
	}
	return map[string]any{"subject": map[string]any{"$type": "com.atproto.admin.defs#repoRef", "did": did}, "takedown": td}
}

// quiet sends a request to both servers for its effect. Anything but a 200
// means later steps can't be trusted.
func (r *Run) quiet(step string, q Req) [2]*response {
	var out [2]*response
	path := "/xrpc/" + q.NSID
	hasBody := q.JSON != nil || q.Bytes != nil
	if q.Method == "" {
		if q.Method = "GET"; hasBody {
			q.Method = "POST"
		}
	}
	var errs [2]error
	r.both(func(i int, s *Side) {
		b, err := r.build(i, path, q, hasBody)
		if errs[i] = err; err != nil {
			return
		}
		b.hdr.Set("X-Forwarded-For", r.freshIP())
		out[i] = s.send(q.Method, b.target, b.hdr, b.body, hasBody)
	})
	for i, s := range r.env.sides {
		if errs[i] != nil {
			r.skip(step, errs[i].Error())
			return [2]*response{}
		}
		if out[i].Err != nil || out[i].Status/100 != 2 {
			r.skip(step, "server "+s.Name+" refused a setup step: "+clip(string(out[i].Raw), 200))
		}
		out[i].Body, _ = parseJSON(out[i].Raw)
	}
	return out
}

// save keeps values from the responses of quiet.
func (r *Run) save(resp [2]*response, name, path string) {
	for i := range resp {
		if resp[i] == nil {
			continue
		}
		if v, ok := resp[i].get(path); ok {
			if s, ok := v.(string); ok {
				r.vars[i][name] = s
				r.vars[i][name+":q"] = url.QueryEscape(s)
				if strings.HasPrefix(s, "at://") {
					r.vars[i][name+".rkey"] = s[strings.LastIndexByte(s, '/')+1:]
				}
			}
		}
	}
}
