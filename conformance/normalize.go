package main

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// This file is the complete list of what the differ hides. Everything else
// is compared literally. A value is never dropped: it is replaced by a
// placeholder that says what type it was and where it was first seen, so a
// wrong format, a wrong cross-reference or a missing value still differs.
//
//	value                         becomes
//	----------------------------  ------------------------------------------
//	the server's hostname         <HOST> (also inside URLs, DIDs and handles)
//	alice7q3k9                    alice: the part of an account's handle and
//	                              email that makes it unique to this run
//	did:plc:...                   <did:alice>, or <did first:step.path>
//	a CID only one server has     <cid first:step.path>. A CID both servers
//	returned                      stays as it is: equal content must hash
//	                              equally, and Result.Same insists on it
//	a TID minted just now         <tid first:step.path>. Other 13 character
//	                              strings, and old TIDs, stay literal
//	a datetime from just now      <now ms Z>: its precision and zone remain
//	unix seconds from just now    <now s>, only in JWT claims and OAuth bodies
//	unix milliseconds, just now   <now epoch-ms>, as in listRepos cursors
//	a JWT                         {header, claims, lifetime, sig}, each
//	                              compared; only random claims are hidden
//	a cursor of time and DID      {time, did}, each compared
//	a did:key or multikey         <key first:step.path>
//	opaque random strings         <random>, only under the keys in opaqueKeys
//	                              and for the patterns in opaquePatterns
//	a version 4 or 7 UUID         <uuid>
//	x and y of a JWK              <random>
//
//	expires_in                    rounded up to the minute when within 3 s of it
//	MST nodes                     left out when the tree holds a key the server
//	                              made up, because keys shape the tree. With
//	                              keys the scenario chose, they are compared
//
// Response headers in ignoredHeaders are not compared at all, nor is the order
// of blocks for the methods in unstableBlockOrder. In lists of every account on
// the server (Req.Others), accounts of other scenarios are summarised.

// recent is how far from the present a timestamp may be and still count as
// minted during this run.
const recent = 2 * time.Hour

// ignoredHeaders say how a response was framed or when, not what it means.
var ignoredHeaders = map[string]string{
	"date":              "differs by definition",
	"connection":        "hop by hop",
	"keep-alive":        "hop by hop",
	"transfer-encoding": "hop by hop",
	"content-length":    "follows from the body, whose content is compared",
	"x-powered-by":      "names the framework",
}

// unstableBlockOrder is where the reference's own answer varies.
var unstableBlockOrder = map[string]string{
	"com.atproto.sync.getRepo":     "the reference streams blocks as reads finish; two runs of it differ",
	"com.atproto.sync.getCheckout": "the same",
	"com.atproto.sync.getBlocks":   "the reference's order varies between runs, with the commit's CID",
}

// opaqueKeys are JSON keys and header names whose string values are random
// and that no client looks inside.
var opaqueKeys = map[string]bool{
	"signature": true, // of an HTTP message; spaces.go checks it
	"jti":       true, "nonce": true, "dpop-nonce": true, "etag": true,
	"access_token": true, "refresh_token": true, "code": true, "kid": true,
	"jkt": true, "ath": true, "ephemeraltoken": true,
}

var opaquePatterns = []struct {
	re   *regexp.Regexp
	with string
}{
	// The signature of a PLC operation. Submitting the operation checks it.
	{regexp.MustCompile(`^[A-Za-z0-9_-]{86}$`), "<signature>"},
	{regexp.MustCompile(`"sig":"[A-Za-z0-9_-]{86}"`), `"sig":"<signature>"`},
	{regexp.MustCompile(`urn:ietf:params:oauth:request_uri:[A-Za-z0-9._~%-]+`), "urn:ietf:params:oauth:request_uri:<random>"},
	// Accounts that pair.sh check made.
	{regexp.MustCompile(`\bissuer-[ab]-[0-9a-f]{10}\b`), "issuer-<check>"},
	// The reference's invite codes start with its hostname, dots as dashes.
	{regexp.MustCompile(`\b[0-9a-f]{8}-[0-9a-f]{4}-[47][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\b`), "<uuid>"},
	{regexp.MustCompile(`\b[ab]-[a-z]+-[a-z2-7]{5}-[a-z2-7]{5}\b`), "<host-with-dashes>-<invite>"},
}

var (
	reDID      = regexp.MustCompile(`did:plc:[a-z2-7]{24}`)
	reKey      = regexp.MustCompile(`(did:key:)?z(Q3s|Dna)[1-9A-HJ-NP-Za-km-z]{40,50}`)
	reCID      = regexp.MustCompile(`\bbaf[a-z2-7]{50,70}\b`)
	reTID      = regexp.MustCompile(`\b[2-7a-j][2-7a-z]{12}\b`)
	reDatetime = regexp.MustCompile(`\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d(\.\d+)?(Z|[+-]\d\d:?\d\d)`)
	reHTTPDate = regexp.MustCompile(`(Mon|Tue|Wed|Thu|Fri|Sat|Sun), \d\d [A-Z][a-z]{2} \d{4} \d\d:\d\d:\d\d GMT`)
	reEpochMs  = regexp.MustCompile(`\b1[6-9]\d{11}\b`)
	reJWT      = regexp.MustCompile(`eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*`)
)

// normalizer rewrites what one server returned. One exists per server and
// scenario, so labels are stable across a scenario's steps.
type normalizer struct {
	hostRE      *regexp.Regexp
	accounts    map[string]string // unique account name -> plain name
	tag, number string            // what else makes handles unique to this run; the same on both servers
	labels      map[string]string // raw value -> placeholder
	shared      map[string]bool   // CIDs both servers have returned; one map for both
	keyFor      func(did, use string) (string, bool)
}

func newNormalizer(host string, shared map[string]bool, keyFor func(did, use string) (string, bool)) *normalizer {
	return &normalizer{
		// Not preceded by a label character, so "data.zz" isn't "dat<HOST>".
		hostRE:   regexp.MustCompile(`(^|[^a-z0-9-])` + regexp.QuoteMeta(host) + `\b`),
		labels:   map[string]string{},
		accounts: map[string]string{},
		shared:   shared,
		keyFor:   keyFor,
	}
}

// bind names a value the scenario knows, such as an account's DID.
func (n *normalizer) bind(raw, label string) {
	if raw != "" {
		n.labels[raw] = label
	}
}

func (n *normalizer) label(kind, raw, where string) string {
	if l, ok := n.labels[raw]; ok {
		return l
	}
	l := fmt.Sprintf("<%s first:%s>", kind, where)
	n.labels[raw] = l
	return l
}

func (n *normalizer) value(where, key string, v any) any {
	switch v := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(v))
		for _, k := range sortedKeys(v) {
			// Keys can hold values too, such as DIDs.
			name := n.str(where+"{key}", "", k)
			if _, jwk := v["kty"]; jwk && (k == "x" || k == "y") {
				out[name] = "<random>"
				continue
			}
			out[name] = n.value(where+"."+name, k, v[k])
		}
		return out
	case []any:
		out := make([]any, len(v))
		for i := range v {
			out[i] = n.value(fmt.Sprintf("%s[%d]", where, i), key, v[i])
		}
		return out
	case string:
		if opaqueKeys[strings.ToLower(key)] && v != "" {
			return "<random>"
		}
		if reJWT.FindString(v) == v && v != "" {
			return n.value(where, key, decodeJWT(v, n.keyFor))
		}
		if at, did, ok := strings.Cut(v, "::"); ok && key == "cursor" {
			return map[string]any{"time": n.str(where+".time", key, at), "did": n.str(where+".did", key, did)}
		}
		return n.str(where, key, v)
	case json.Number:
		if key == "expires_in" {
			if i := atoi(v); i%60 > 56 {
				return json.Number(fmt.Sprint(i + 60 - i%60))
			}
		}
	case epoch:
		if t := time.Unix(int64(v), 0); isRecent(t) {
			return "<now s>"
		}
		return json.Number(fmt.Sprint(int64(v)))
	}
	return v
}

// epoch is a number known to be unix seconds.
type epoch int64

func (n *normalizer) str(where, key, s string) string {
	s = n.hostRE.ReplaceAllString(s, "${1}<HOST>")
	for unique, plain := range n.accounts {
		s = strings.ReplaceAll(s, unique, plain)
	}
	if n.tag != "" {
		s = strings.ReplaceAll(strings.ReplaceAll(s, n.tag, "<run>"), n.number+".<HOST>", "<digits>.<HOST>")
	}
	for _, p := range opaquePatterns {
		s = p.re.ReplaceAllString(s, p.with)
	}
	s = reJWT.ReplaceAllString(s, "<jwt>")
	s = reDID.ReplaceAllStringFunc(s, func(m string) string { return n.label("did", m, where) })
	s = reKey.ReplaceAllStringFunc(s, func(m string) string {
		bare := strings.TrimPrefix(m, "did:key:")
		l := n.label("key", bare, where)
		if bare != m {
			return "did:key:" + l
		}
		return l
	})
	s = reCID.ReplaceAllStringFunc(s, func(m string) string {
		if n.shared[m] {
			return m
		}
		return n.label("cid", m, where)
	})
	s = reDatetime.ReplaceAllStringFunc(s, normalizeDatetime)
	s = reHTTPDate.ReplaceAllStringFunc(s, func(m string) string {
		if t, err := time.Parse("Mon, 02 Jan 2006 15:04:05 GMT", m); err == nil && isRecent(t) {
			return "<now httpdate>"
		}
		return m
	})
	s = reEpochMs.ReplaceAllStringFunc(s, func(m string) string {
		if i, err := strconv.ParseInt(m, 10, 64); err == nil && isRecent(time.UnixMilli(i)) {
			return "<now epoch-ms>"
		}
		return m
	})
	s = reTID.ReplaceAllStringFunc(s, func(m string) string {
		if t, ok := tidTime(m); ok && isRecent(t) {
			return n.label("tid", m, where)
		}
		return m
	})
	return s
}

func normalizeDatetime(m string) string {
	t, err := time.Parse(time.RFC3339Nano, m[:10]+"T"+m[11:])
	if err != nil || !isRecent(t) {
		return m
	}
	parts := reDatetime.FindStringSubmatch(m)
	frac := map[int]string{0: "s", 4: "ms"}[len(parts[1])]
	if frac == "" {
		frac = "not-ms" // a variable number of digits: don't say how many
	}
	if m[10] == ' ' {
		frac = "with a space, " + frac // SQL's format, not RFC 3339
	}
	return "<now " + frac + " " + parts[2] + ">"
}

func isRecent(t time.Time) bool {
	d := time.Since(t)
	return d < recent && d > -recent
}

const tidAlphabet = "234567abcdefghijklmnopqrstuvwxyz"

func tidTime(s string) (time.Time, bool) {
	var v uint64
	for _, c := range s {
		i := strings.IndexRune(tidAlphabet, c)
		if i < 0 {
			return time.Time{}, false
		}
		v = v<<5 | uint64(i)
	}
	return time.UnixMicro(int64(v >> 10)), true
}

// collectCIDs adds every CID in v to into.
func collectCIDs(v any, into map[string]bool) {
	switch v := v.(type) {
	case map[string]any:
		for _, x := range v {
			collectCIDs(x, into)
		}
	case []any:
		for _, x := range v {
			collectCIDs(x, into)
		}
	case string:
		for _, m := range reCID.FindAllString(v, -1) {
			into[m] = true
		}
	}
}
