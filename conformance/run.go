package main

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Finding is a difference in one step's response.
type Finding struct {
	Scenario string `json:"scenario"`
	Step     string `json:"step"`
	Endpoint string `json:"endpoint"`
	Delta
	Request string `json:"request"` // as sent to A, for reproducing it
	Allowed string `json:"allowed,omitempty"`
}

// stepStat records that a step ran and what both servers answered.
type stepStat struct {
	Scenario, Step, Endpoint string
	StatusA, StatusB         int
	Differs                  bool
}

// Runner is what scenarios share. Scenarios may run concurrently.
type Runner struct {
	env     *env
	lex     *lexicons
	started time.Time
	nextIP  atomic.Int64
	tag     string       // makes this run's account names new to both servers
	made    atomic.Int64 // accounts made so far
	fences  [2]fenceAccount
	fenceMu [2]sync.Mutex
	verbose bool
}

// Run is one scenario in progress, and afterwards its results.
type Run struct {
	*Runner
	findings   []Finding
	steps      []stepStat
	skipped    []string        // steps that could not run, and why
	broken     []string        // the harness itself is wrong: an expectation about the reference failed
	shared     map[string]bool // CIDs both servers have returned
	serverKeys bool            // a server has chosen a record key, which shapes the repo's tree
	hoseAt     [2]int          // frames of each firehose already looked at
	name       string
	num        int
	ip         string
	vars       [2]map[string]string
	norm       [2]*normalizer
	pairs      *pairs
	seen       map[string]int
	keys       int // how many times key was called
	accts      []string
}

// Req describes a request. Strings in it may contain ${name}, filled in from
// each side's own variables.
type Req struct {
	Method  string            // default GET, or POST when there is a body
	NSID    string            // /xrpc/<NSID>, or
	Path    string            // any path
	Query   string            // raw, after expansion (values are not escaped for you)
	Auth    string            // "", "admin", an account name, "name:refresh", or a whole header value
	Headers map[string]string // an empty value removes a default header
	JSON    any               // marshalled, then expanded
	Body    string            // raw body, expanded
	Bytes   []byte            // raw body, not expanded
	CT      string            // content type; default application/json when there is a body, "-" for none
	Want    int               // status the reference must give; 0 means 200; -1 means anything
	Note    string            // shown in reports instead of the endpoint's name when useful
	Both    map[string][2]string
	// Upstream also compares what each server forwarded to confnet.
	Upstream bool
	// Others names a list in the response that covers every account on the
	// server. Entries of accounts outside this scenario are folded into a
	// summary of their shapes.
	Others string
	// KeepRaw compares the body as text, whatever its content type.
	KeepRaw bool
}

// Result is a step's outcome on both sides.
type Result struct {
	r    *Run
	step string
	resp [2]*response
	ep   string
	req  string
	ran  bool
}

var reVar = regexp.MustCompile(`\$\{([^}]+)\}`)

func (r *Run) expand(side int, s string) (string, error) {
	var missing []string
	out := reVar.ReplaceAllStringFunc(s, func(m string) string {
		v, ok := r.vars[side][m[2:len(m)-1]]
		if !ok {
			missing = append(missing, m)
		}
		return v
	})
	if missing != nil {
		return "", fmt.Errorf("server %s never returned %s", r.env.sides[side].Name, strings.Join(missing, ", "))
	}
	return out, nil
}

func (r *Run) skip(step, why string) {
	r.skipped = append(r.skipped, fmt.Sprintf("%s / %s: %s", r.name, step, why))
}

func (r *Run) harnessError(step, format string, args ...any) {
	r.broken = append(r.broken, fmt.Sprintf("%s / %s: %s", r.name, step, fmt.Sprintf(format, args...)))
}

// Do sends a request to both servers, compares the responses and records the
// differences.
func (r *Run) Do(step string, q Req) *Result {
	if r.seen[step]++; r.seen[step] > 1 {
		step = fmt.Sprintf("%s#%d", step, r.seen[step])
	}
	res := &Result{r: r, step: step}
	path := q.Path
	if q.NSID != "" {
		path = "/xrpc/" + q.NSID
	}
	method := q.Method
	hasBody := q.JSON != nil || q.Body != "" || q.Bytes != nil
	if method == "" {
		method = "GET"
		if hasBody {
			method = "POST"
		}
	}
	res.ep = q.NSID
	if res.ep == "" {
		res.ep = method + " " + strings.SplitN(path, "?", 2)[0]
	}

	type built struct {
		target string
		hdr    http.Header
		body   []byte
	}
	var sends [2]built
	for i := range r.env.sides {
		b, err := r.build(i, path, q, hasBody)
		if err != nil {
			r.skip(step, err.Error())
			return res
		}
		sends[i] = built{b.target, b.hdr, b.body}
	}
	res.req = describe(method, sends[0].target, sends[0].hdr, sends[0].body)
	if q.Upstream {
		// One side at a time, so that each capture has one possible sender.
		for i, s := range r.env.sides {
			_, _ = r.env.drainCaptures()
			res.resp[i] = s.send(method, sends[i].target, sends[i].hdr, sends[i].body, hasBody)
			ups, err := r.env.drainCaptures()
			if err != nil {
				r.harnessError(step, "reading captures: %v", err)
			}
			res.resp[i].ups = ups
		}
	} else {
		r.both(func(i int, s *Side) {
			res.resp[i] = s.send(method, sends[i].target, sends[i].hdr, sends[i].body, hasBody)
		})
	}
	res.ran = true
	r.compare(res, q)
	return res
}

func (r *Run) build(i int, path string, q Req, hasBody bool) (out struct {
	target string
	hdr    http.Header
	body   []byte
}, err error) {
	x := func(s string) string {
		v, e := r.expand(i, s)
		if e != nil && err == nil {
			err = e
		}
		return v
	}
	out.target = x(path)
	if q.Query != "" {
		out.target += "?" + x(q.Query)
	}
	out.hdr = http.Header{
		"User-Agent": {"cocoon-conformance"}, "X-Forwarded-For": {r.ip}, "X-Forwarded-Proto": {"https"},
	}
	if q.Auth != "" {
		out.hdr.Set("Authorization", r.auth(q.Auth, x))
	}
	switch {
	case q.JSON != nil:
		b, e := marshal(q.JSON)
		if e != nil {
			return out, e
		}
		out.body = []byte(x(string(b)))
	case q.Bytes != nil:
		out.body = q.Bytes
	default:
		out.body = []byte(x(q.Body))
	}
	if ct := q.CT; hasBody && ct != "-" {
		if ct == "" {
			ct = "application/json"
		}
		out.hdr.Set("Content-Type", ct)
	} else if ct != "" && ct != "-" {
		out.hdr.Set("Content-Type", ct)
	}
	// Browsers send Origin with every cross-origin request, and cocoon leaves
	// CORS headers out without it.
	out.hdr.Set("Origin", "https://app."+r.env.zone)
	for k, v := range q.Headers {
		if v == "" {
			out.hdr.Del(k)
			continue
		}
		out.hdr.Set(k, x(v))
	}
	for k, v := range q.Both {
		out.hdr.Set(k, x(v[i]))
	}
	return out, err
}

func (r *Run) auth(a string, x func(string) string) string {
	if a == "admin" {
		return "Basic " + base64.StdEncoding.EncodeToString([]byte("admin:"+r.env.admin))
	}
	if strings.Contains(a, " ") {
		return x(a)
	}
	if name, ok := strings.CutSuffix(a, ":refresh"); ok {
		return x("Bearer ${" + name + ".refresh}")
	}
	return x("Bearer ${" + a + ".access}")
}

func marshal(v any) ([]byte, error) {
	var b bytes.Buffer
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(false)
	err := e.Encode(v)
	return bytes.TrimRight(b.Bytes(), "\n"), err
}

// compare normalizes both responses and records where they differ.
func (r *Run) compare(res *Result, q Req) {
	a, b := res.resp[0], res.resp[1]
	want := q.Want
	if want == 0 {
		want = 200
	}
	for i, resp := range res.resp {
		if r.env.sides[i].Kind == "ref" && want > 0 && resp.Status != want {
			r.harnessError(res.step, "reference answered %d, expected %d: %s\n    request: %s", resp.Status, want, clip(string(resp.Raw), 300), res.req)
		}
	}
	var trees [2]map[string]any
	cids := [2]map[string]bool{{}, {}}
	for i, resp := range res.resp {
		if resp.Err != nil {
			trees[i] = map[string]any{"transportError": transportError(resp.Err)}
			continue
		}
		resp.Body = r.decodeBody(resp.Headers, resp.Raw, q.KeepRaw)
		if t, ok := resp.Body.(map[string]any); ok {
			r.noteServerKeys(t)
			if _, unstable := unstableBlockOrder[q.NSID]; unstable {
				delete(t, "order")
			}
			if q.Others != "" {
				r.foldOthers(i, t, q.Others)
			}
		}
		collectCIDs(resp.Body, cids[i])
	}
	for c := range cids[0] {
		if cids[1][c] {
			r.shared[c] = true
		}
	}
	for i, resp := range res.resp {
		if resp.Err != nil {
			continue
		}
		n := r.norm[i]
		trees[i] = map[string]any{
			"status":  json.Number(strconv.Itoa(resp.Status)),
			"headers": n.headers(res.step, resp.Headers),
			"body":    n.value(res.step, "", resp.Body),
		}
		if q.Upstream {
			trees[i]["upstream"] = r.upstreamTree(i, res.step, resp.ups)
		}
	}
	deltas := r.pairs.diff(trees[0], trees[1])
	// When one server accepts a request and the other doesn't, every header and
	// field differs too. Report that once, with both outcomes.
	if a.Err == nil && b.Err == nil && a.Status != b.Status {
		deltas = []Delta{{Path: "status", A: outcome(trees[0]), B: outcome(trees[1])}}
	}
	r.steps = append(r.steps, stepStat{r.name, res.step, res.ep, a.Status, b.Status, len(deltas) > 0})
	for _, d := range deltas {
		r.findings = append(r.findings, Finding{Scenario: r.name, Step: res.step, Endpoint: res.ep, Delta: d, Request: res.req})
	}
	if r.verbose {
		fmt.Fprintf(os.Stderr, "%-60s %d %d %d\n", r.name+"/"+res.step, a.Status, b.Status, len(deltas))
	}
}

func outcome(t map[string]any) string {
	s := render(t["status"])
	if b, ok := t["body"].(map[string]any); ok && s[0] != '2' {
		return fmt.Sprintf("%s %s", s, render(b))
	}
	return s + " " + clip(render(t["body"]), 200)
}

func transportError(err error) string {
	s := err.Error()
	if i := strings.LastIndex(s, ": "); i >= 0 {
		s = s[i+2:]
	}
	return s
}

func (n *normalizer) headers(step string, h http.Header) map[string]any {
	out := map[string]any{}
	for k, v := range lower(h) {
		if _, skip := ignoredHeaders[k]; skip {
			continue
		}
		where := step + ".headers." + k
		switch k {
		case "vary", "access-control-expose-headers", "access-control-allow-methods", "access-control-allow-headers", "cache-control":
			// Comma separated sets: order and folding don't matter.
			set := map[string]bool{}
			for _, p := range strings.Split(strings.Join(v, ","), ",") {
				if p = strings.ToLower(strings.TrimSpace(p)); p != "" {
					set[p] = true
				}
			}
			out[k] = strings.Join(slices.Sorted(maps.Keys(set)), ", ")
		case "set-cookie":
			out[k] = n.cookies(where, v)
		case "ratelimit-reset":
			if i, err := strconv.ParseInt(v[0], 10, 64); err == nil {
				out[k] = n.value(where, k, epoch(i))
				continue
			}
			out[k] = v[0]
		default:
			if len(v) == 1 {
				out[k] = n.value(where, k, v[0])
			} else {
				out[k] = n.value(where, k, toAny(v))
			}
		}
	}
	return out
}

// cookies compares names and attributes, not values.
func (n *normalizer) cookies(where string, v []string) any {
	out := map[string]any{}
	for _, c := range v {
		parts := strings.Split(c, ";")
		name, _, _ := strings.Cut(parts[0], "=")
		attrs := []string{}
		for _, p := range parts[1:] {
			p = strings.ToLower(strings.TrimSpace(p))
			if strings.HasPrefix(p, "expires=") {
				p = "expires"
			}
			attrs = append(attrs, p)
		}
		slices.Sort(attrs)
		out[name] = n.str(where, "", strings.Join(attrs, "; "))
	}
	return out
}

func (r *Run) decodeBody(h http.Header, b []byte, keepRaw bool) any {
	switch h.Get("Content-Encoding") {
	case "gzip":
		if z, err := gzip.NewReader(bytes.NewReader(b)); err == nil {
			if plain, err := io.ReadAll(z); err == nil {
				b = plain
			}
		}
	}
	ct, _, _ := strings.Cut(h.Get("Content-Type"), ";")
	switch strings.TrimSpace(strings.ToLower(ct)) {
	case "application/vnd.ipld.car":
		return decodeCAR(b, r.serverKeys, r.verifyCommit)
	case "application/vnd.dasl.star":
		return decodeSTAR(b)
	case "application/json", "application/did+ld+json":
		if !keepRaw {
			if v, err := parseJSON(b); err == nil {
				return v
			}
		}
	}
	if len(b) == 0 {
		return ""
	}
	for _, c := range b {
		if c == 0 || c > 0x7e {
			return map[string]any{"$binary": base64.StdEncoding.EncodeToString(b)}
		}
	}
	return string(b)
}

// verifyCommit reports whether a commit block is signed by its account's key.
func (r *Run) verifyCommit(commit map[string]any, raw []byte) string {
	did, _ := commit["did"].(string)
	sigObj, _ := commit["sig"].(map[string]any)
	s, _ := sigObj["$bytes"].(string)
	sig, err := base64.RawStdEncoding.DecodeString(s)
	if err != nil {
		return "unreadable"
	}
	unsigned := map[string]any{}
	for k, v := range commit {
		if k != "sig" {
			unsigned[k] = v
		}
	}
	msg, err := encodeCBOR(unsigned)
	if err != nil {
		return err.Error()
	}
	key, ok := r.env.keyFor(did, "atproto")
	if !ok {
		return "no key for " + did
	}
	if !verifySig(key, msg, sig) {
		return "INVALID"
	}
	return "valid"
}

// upstreamTree renders the requests confnet received from side i.
func (r *Run) upstreamTree(i int, step string, ups []capture) any {
	n := r.norm[i]
	out := []any{}
	for j, c := range ups {
		where := fmt.Sprintf("%s.upstream[%d]", step, j)
		// Identity lookups are cached by each server in its own way; only
		// forwarded calls are part of the contract.
		if strings.HasPrefix(c.Path, "/.well-known/") {
			continue
		}
		hdr := map[string]any{}
		for k, v := range lower(c.Headers) {
			if _, skip := ignoredHeaders[k]; skip && k != "content-length" {
				continue
			}
			val := strings.Join(v, ", ")
			if tok, ok := strings.CutPrefix(val, "Bearer "); ok {
				hdr[k] = map[string]any{"scheme": "Bearer", "token": n.value(where+"."+k, "", tok)}
				continue
			}
			hdr[k] = n.value(where+"."+k, k, val)
		}
		body := r.decodeBody(c.Headers, c.Body, false)
		out = append(out, map[string]any{
			"host": c.Host, "method": c.Method, "path": n.str(where, "", c.Path), "query": n.str(where, "", c.Query),
			"headers": hdr, "body": n.value(where+".body", "", body), "chunked": c.Length < 0,
		})
	}
	return out
}

func describe(method, target string, h http.Header, body []byte) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s %s", method, clip(target, 600))
	for _, k := range slices.Sorted(maps.Keys(h)) {
		if k == "User-Agent" || strings.HasPrefix(k, "X-Forwarded") {
			continue
		}
		fmt.Fprintf(&b, " | %s: %s", k, clip(strings.Join(h[k], ", "), 60))
	}
	if len(body) > 0 {
		fmt.Fprintf(&b, " | %s", clip(strconv.Quote(string(body)), 600))
	}
	return b.String()
}

func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return fmt.Sprintf("%s...(%d bytes)", s[:n], len(s))
}

// get finds a value in a response body by a dotted path such as
// "body.records.0.cid" or "headers.atproto-repo-rev".
func (resp *response) get(path string) (any, bool) {
	root, rest, _ := strings.Cut(path, ".")
	var v any
	switch root {
	case "headers":
		s := resp.Headers.Get(rest)
		return s, s != ""
	case "body":
		v = resp.Body
	default:
		return nil, false
	}
	for rest != "" {
		var k string
		k, rest, _ = strings.Cut(rest, ".")
		switch x := v.(type) {
		case map[string]any:
			var ok bool
			if v, ok = x[k]; !ok {
				return nil, false
			}
		case []any:
			i, err := strconv.Atoi(k)
			if err != nil || i < 0 || i >= len(x) {
				return nil, false
			}
			v = x[i]
		default:
			return nil, false
		}
	}
	return v, true
}

// Save keeps a value from each server's response for later steps.
func (res *Result) Save(name, path string) *Result {
	if !res.ran {
		return res
	}
	for i, resp := range res.resp {
		if v, ok := resp.get(path); ok && v != nil {
			s := fmt.Sprint(v)
			res.r.vars[i][name] = s
			if u := url.QueryEscape(s); u != s {
				res.r.vars[i][name+":q"] = u
			} else {
				res.r.vars[i][name+":q"] = s
			}
			if strings.HasPrefix(s, "at://") {
				res.r.vars[i][name+".rkey"] = s[strings.LastIndexByte(s, '/')+1:]
			}
		}
	}
	return res
}

// Same insists that both servers returned literally the same value, for
// values that depend on nothing but the request, such as a record's CID.
func (res *Result) Same(path string) *Result {
	if !res.ran {
		return res
	}
	a, okA := res.resp[0].get(path)
	b, okB := res.resp[1].get(path)
	if okA && okB && render(a) != render(b) {
		res.r.findings = append(res.r.findings, Finding{
			Scenario: res.r.name, Step: res.step, Endpoint: res.ep, Request: res.req,
			Delta: Delta{Path: path + " (must be equal)", A: render(a), B: render(b)},
		})
	}
	return res
}

// Account creates an account on both servers, outside the comparison, and
// defines ${name.did}, .handle, .access, .refresh, .password and .email, and
// .Handle and .Email, which differ from them in case.
//
// Calling it again with the same name makes a new account under that name.
func (r *Run) Account(name string) {
	label := name + strconv.FormatInt(r.made.Add(1), 36) + r.tag
	var resps [2]*response
	r.both(func(i int, s *Side) {
		r.norm[i].accounts[label] = name
		r.norm[i].accounts[capital(label)] = capital(name)
		handle := label + "." + s.Host
		v := r.vars[i]
		v[name+".handle"], v[name+".email"], v[name+".password"] = handle, handle[:strings.IndexByte(handle, '.')]+"@"+s.Host, "password-"+name
		v[name+".Handle"], v[name+".Email"] = capital(handle), capital(v[name+".email"])
		body, _ := json.Marshal(map[string]string{"handle": handle, "email": v[name+".email"], "password": v[name+".password"]})
		resps[i] = s.send("POST", "/xrpc/com.atproto.server.createAccount", http.Header{
			"Content-Type": {"application/json"}, "X-Forwarded-For": {r.freshIP()},
		}, body, true)
	})
	for i, s := range r.env.sides {
		v, resp := r.vars[i], resps[i]
		if resp.Err != nil || resp.Status != 200 {
			r.harnessError("account "+name, "createAccount on %s: %d %s %v", s.Name, resp.Status, resp.Raw, resp.Err)
			continue
		}
		var out struct{ Did, AccessJwt, RefreshJwt string }
		_ = json.Unmarshal(resp.Raw, &out)
		v[name+".did"], v[name+".access"], v[name+".refresh"] = out.Did, out.AccessJwt, out.RefreshJwt
		r.norm[i].bind(out.Did, "<did:"+name+">")
		if k, ok := r.env.keyFor(out.Did, "atproto"); ok {
			r.norm[i].bind(strings.TrimPrefix(k, "did:key:"), "<key:"+name+".atproto>")
		}
		if k, ok := r.env.keyFor(out.Did, "atproto_kem"); ok {
			r.norm[i].bind(strings.TrimPrefix(k, "did:key:"), "<key:"+name+".kem>")
		}
	}
	if !slices.Contains(r.accts, name) {
		r.accts = append(r.accts, name)
	}
}

// Set defines a variable with a value that may use other variables.
func (r *Run) Set(name, tmpl string) {
	for i := range r.vars {
		if v, err := r.expand(i, tmpl); err == nil {
			r.vars[i][name] = v
		}
	}
}

// Respond programs confnet. Body may be a string or a value to marshal.
func (r *Run) Respond(u Upstream) {
	if u.Status == 0 {
		u.Status = 200
	}
	if err := r.env.post("/respond", u); err != nil {
		r.harnessError("respond", "%v", err)
	}
}

func (r *Run) TXT(name string, values []string) {
	if err := r.env.post("/txt", map[string]any{"name": name, "values": values}); err != nil {
		r.harnessError("txt", "%v", err)
	}
}

// freshIP gives a client address no other step has used, so that rate limits
// keyed by address don't interfere.
func (r *Runner) freshIP() string {
	n := r.nextIP.Add(1)
	return fmt.Sprintf("198.%d.%d.%d", 18+n>>16&1, n>>8&255, n&255)
}

// both runs do for the two sides at once.
func (r *Runner) both(do func(i int, s *Side)) {
	var wg sync.WaitGroup
	for i, s := range r.env.sides {
		wg.Go(func() { do(i, s) })
	}
	wg.Wait()
}

// FreshIP moves the rest of the scenario to a new client address.
func (r *Run) FreshIP() { r.ip = r.freshIP() }

var reMailToken = regexp.MustCompile(`\b[A-Za-z0-9]{5}-[A-Za-z0-9]{5}\b`)

// MailToken reads the token mailed to an account into ${var}, and compares
// its format, which clients validate before sending it back.
func (r *Run) MailToken(step, name, v string) {
	forms := [2]any{}
	for i := range r.env.sides {
		data, err := r.env.waitMail(r.vars[i][name+".email"], func(s string) bool { return reMailToken.MatchString(mailText(s)) })
		if err != nil {
			r.skip(step, fmt.Sprintf("server %s: %v", r.env.sides[i].Name, err))
			forms[i] = "(no mail with a token)"
			continue
		}
		tok := reMailToken.FindString(mailText(data))
		r.vars[i][v] = tok
		form := "?"
		switch {
		case regexp.MustCompile(`^[A-Z2-7]{5}-[A-Z2-7]{5}$`).MatchString(tok):
			form = "XXXXX-XXXXX, upper case base32"
		case regexp.MustCompile(`^[a-z2-7]{5}-[a-z2-7]{5}$`).MatchString(tok):
			form = "xxxxx-xxxxx, lower case base32"
		default:
			form = "other: " + tok
		}
		forms[i] = form
	}
	for _, d := range r.pairs.diff(forms[0], forms[1]) {
		d.Path = "mail token format"
		r.findings = append(r.findings, Finding{Scenario: r.name, Step: step, Endpoint: "mail", Delta: d})
	}
}

// mailText undoes just enough MIME to search a message: the subject, and the
// body with quoted-printable soft breaks and base64 parts decoded.
func mailText(s string) string {
	s = strings.ReplaceAll(strings.ReplaceAll(s, "=\r\n", ""), "=\n", "")
	var out strings.Builder
	for _, part := range strings.Split(s, "\r\n\r\n") {
		out.WriteString(part + "\n")
		joined := strings.Join(strings.Fields(strings.SplitN(part, "\r\n--", 2)[0]), "")
		if b, err := base64.StdEncoding.DecodeString(joined); err == nil {
			out.Write(append(b, '\n'))
		}
	}
	return regexp.MustCompile(`(?i)(boundary|message-id)[^\n]*`).ReplaceAllString(out.String(), "")
}

// foldOthers replaces list entries about other scenarios' accounts, which run
// at the same time, with how many there are and which forms they take.
func (r *Run) foldOthers(i int, body map[string]any, list string) {
	items, ok := body[list].([]any)
	if !ok {
		return
	}
	mine := map[string]bool{}
	for _, a := range r.accts {
		mine[r.vars[i][a+".did"]] = true
	}
	own, shapes := []any{}, map[string]any{}
	others := 0
	for _, it := range items {
		m, _ := it.(map[string]any)
		if did, _ := m["did"].(string); mine[did] {
			own = append(own, it)
			continue
		}
		others++
		var kinds []string
		for _, k := range sortedKeys(m) {
			kind := fmt.Sprintf("%T", m[k])
			if k == "active" || k == "status" {
				kind = render(m[k])
			}
			kinds = append(kinds, k+"="+kind)
		}
		shapes[strings.Join(kinds, " ")] = true
	}
	count := fmt.Sprint(others)
	if others > 100 {
		count = "over 100"
	}
	body[list] = own
	body["(other accounts in "+list+")"] = map[string]any{"count": count, "forms": shapes}
}

// key gives record keys that are the same on both servers, so that their
// trees have the same shape.
func (r *Run) key() string {
	r.keys++
	s := ""
	for n := r.keys; len(s) < 4; n /= 32 {
		s = string(tidAlphabet[n%32]) + s
	}
	return "3kffffff2" + s
}

func capital(s string) string { return strings.ToUpper(s[:1]) + s[1:] }

// noteServerKeys looks for a new record whose key the server made up.
func (r *Run) noteServerKeys(body map[string]any) {
	check := func(v any) {
		uri, _ := dig(v, "uri").(string)
		if t, ok := tidTime(uri[strings.LastIndexByte(uri, '/')+1:]); ok && isRecent(t) {
			r.serverKeys = true
		}
	}
	check(body)
	if rs, ok := body["results"].([]any); ok {
		for _, x := range rs {
			check(x)
		}
	}
}
