package server

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/haileyok/cocoon/models"
	"github.com/ipfs/go-cid"
)

// mergeFixture is a server whose AppView has followed the account up to rev,
// after which the account wrote a profile and posts.
type mergeFixture struct {
	s       *Server
	account *testAccount
	auth    map[string]string
	up      *fakeUpstream
	rev     string

	answers map[string]string // by method
	status  int
	header  http.Header
}

const testBlobCID = "bafkreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku"

func newMergeFixture(t *testing.T, ops ...Op) *mergeFixture {
	t.Helper()
	f := &mergeFixture{answers: map[string]string{}, status: 200, header: http.Header{"Content-Type": {"application/json"}}}
	f.s, f.account, f.auth, f.up = newUpstreamServer(t, nil, func(w http.ResponseWriter, r *http.Request) {
		method := strings.TrimPrefix(r.URL.Path, "/xrpc/")
		if strings.Contains(r.URL.RawQuery, "depth=0") {
			method += "#parent"
		}
		for name, values := range f.header {
			w.Header()[name] = values
		}
		w.WriteHeader(f.status)
		io.WriteString(w, f.answers[method])
	})
	f.s.evtman = f.s.newTestEvtman(t)
	f.s.repoman = NewRepoMan(f.s)
	f.s.seedGenesisRepo(t, f.account.Did, f.account.SigningKey)
	mustApply(t, f.s, f.account.Did, Op{Type: OpTypeCreate, Collection: postCollection, Rkey: strPtr("old"), Record: rmPostRecord("old")})
	f.rev = mustRepoActor(t, f.s, f.account.Did).Rev
	f.header.Set("Atproto-Repo-Rev", f.rev)
	blob, err := cid.Decode(testBlobCID)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.s.db.Client().Create(&models.Blob{Did: f.account.Did, Cid: blob.Bytes(), Storage: "sqlite"}).Error; err != nil {
		t.Fatal(err)
	}
	for _, op := range ops {
		mustApply(t, f.s, f.account.Did, op)
	}
	return f
}

func (f *mergeFixture) get(t *testing.T, method string, params url.Values) (status int, header http.Header, body string) {
	t.Helper()
	if params == nil {
		params = url.Values{}
		if method != "app.bsky.feed.getTimeline" {
			params.Set("actor", f.account.Did)
		}
	}
	w := serve(f.s, "GET", "/xrpc/"+method+"?"+params.Encode(), "", f.auth)
	return w.Code, w.Header(), w.Body.String()
}

func createPost(rkey string, fields string) Op {
	record := MarshalableMap{}
	if err := json.Unmarshal([]byte(`{"$type":"app.bsky.feed.post","text":"`+rkey+`","createdAt":"2026-01-01T00:00:00Z"`+fields+`}`), (*map[string]any)(&record)); err != nil {
		panic(err)
	}
	return Op{Type: OpTypeCreate, Collection: postCollection, Rkey: strPtr(rkey), Record: &record}
}

func createProfile(fields string) Op {
	record := MarshalableMap{}
	if err := json.Unmarshal([]byte(`{"$type":"app.bsky.actor.profile"`+fields+`}`), (*map[string]any)(&record)); err != nil {
		panic(err)
	}
	return Op{Type: OpTypeCreate, Collection: profileCollection, Rkey: strPtr("self"), Record: &record}
}

func image(size int) string {
	return fmt.Sprintf(`{"$type":"blob","ref":{"$link":%q},"mimeType":"image/png","size":%d}`, testBlobCID, size)
}

// expand fills in the account's DID and handle, and the URL of an image of
// theirs.
func (f *mergeFixture) expand(s string) string {
	return strings.NewReplacer("DID", f.account.Did, "HANDLE", f.account.Handle,
		"IMAGE", "https://"+testHostname+"/xrpc/com.atproto.sync.getBlob?did="+f.account.Did+"&cid="+testBlobCID).Replace(s)
}

// checkJSON compares JSON values. "TIME" and "CID" in want stand for anything.
func checkJSON(t *testing.T, got, want string) {
	t.Helper()
	var g, w any
	if err := json.Unmarshal([]byte(got), &g); err != nil {
		t.Fatalf("%v in %s", err, got)
	}
	if err := json.Unmarshal([]byte(want), &w); err != nil {
		t.Fatalf("%v in %s", err, want)
	}
	var blank func(g, w any)
	blank = func(g, w any) {
		switch w := w.(type) {
		case map[string]any:
			g, _ := g.(map[string]any)
			for k, v := range w {
				if s, ok := g[k].(string); ok && s != "" && (v == "TIME" || v == "CID") {
					g[k] = v
				} else {
					blank(g[k], v)
				}
			}
		case []any:
			g, _ := g.([]any)
			for i := range min(len(g), len(w)) {
				blank(g[i], w[i])
			}
		}
	}
	blank(g, w)
	if !reflect.DeepEqual(g, w) {
		gb, _ := json.MarshalIndent(g, "", " ")
		wb, _ := json.MarshalIndent(w, "", " ")
		t.Errorf("got\n%s\nwant\n%s", gb, wb)
	}
}

func checkMerged(t *testing.T, status int, header http.Header) {
	t.Helper()
	lag, err := strconv.Atoi(header.Get("Atproto-Upstream-Lag"))
	if status != 200 || err != nil || lag < 0 || lag > 60_000 || header.Get("Atproto-Repo-Rev") != "" ||
		header.Get("Content-Type") != "application/json; charset=utf-8" {
		t.Errorf("status %d, header %v", status, header)
	}
}

const (
	before = "2020-01-01T00:00:00.000Z" // the local records
	future = "2099-01-01T00:00:00.000Z"
)

// feedItem is a post by author in a feed.
func feedItem(rkey, author, indexedAt, more string) string {
	return fmt.Sprintf(`{"post":{"uri":"at://%[2]s/app.bsky.feed.post/%[1]s","cid":"x","author":{"did":%[2]q,"handle":"h","displayName":"Old","avatar":"old","labels":[]},"record":{"text":"\u00e9"},"indexedAt":%[3]q}%[4]s}`, rkey, author, indexedAt, more)
}

// ownPost is how a local post is shown.
func ownPost(rkey, author, more string) string {
	return fmt.Sprintf(`{"uri":"at://DID/app.bsky.feed.post/%[1]s","cid":"CID","likeCount":0,"replyCount":0,"repostCount":0,"quoteCount":0,"author":{"did":"DID","handle":"HANDLE"%[2]s},"record":{"$type":"app.bsky.feed.post","text":"%[1]s","createdAt":"2026-01-01T00:00:00Z"%[3]s,"indexedAt":"TIME"}`,
		rkey, author, more)
}

func TestReadAfterWriteProfile(t *testing.T) {
	f := newMergeFixture(t, createProfile(`,"displayName":"New","avatar":`+image(1)))
	profile := func(did string) string {
		return `{"did":"` + did + `","handle":"h","displayName":"Old","description":"old","banner":"old","avatar":"old","followersCount":5}`
	}
	const merged = `{"did":"DID","handle":"h","displayName":"New","avatar":"IMAGE","followersCount":5}`
	f.answers["app.bsky.actor.getProfile"] = profile(f.account.Did)
	status, header, body := f.get(t, "app.bsky.actor.getProfile", url.Values{"actor": {f.account.Did}})
	checkMerged(t, status, header)
	checkJSON(t, body, f.expand(merged))

	f.answers["app.bsky.actor.getProfiles"] = `{"profiles":[` + profile("did:web:x.test") + `,` + profile(f.account.Did) + `]}`
	status, header, body = f.get(t, "app.bsky.actor.getProfiles", url.Values{"actors": {"did:web:x.test", f.account.Did}})
	checkMerged(t, status, header)
	checkJSON(t, body, f.expand(`{"profiles":[`+profile("did:web:x.test")+`,`+merged+`]}`))

	// Somebody else's profile stays as it is.
	f.answers["app.bsky.actor.getProfile"] = profile("did:web:x.test")
	status, header, body = f.get(t, "app.bsky.actor.getProfile", url.Values{"actor": {"did:web:x.test"}})
	checkMerged(t, status, header)
	checkJSON(t, body, profile("did:web:x.test"))

	// Images come from the AppView's CDN if it is configured.
	f.s.config.AppViewCDNPattern = "https://cdn.test/%s/plain/%s/%s@jpeg"
	f.answers["app.bsky.actor.getProfile"] = profile(f.account.Did)
	_, _, body = f.get(t, "app.bsky.actor.getProfile", url.Values{"actor": {f.account.Did}})
	if want := `"avatar":"https://cdn.test/avatar/plain/` + f.account.Did + `/` + testBlobCID + `@jpeg"`; !strings.Contains(body, want) {
		t.Errorf("%s doesn't have %s", body, want)
	}
}

func TestReadAfterWriteFeeds(t *testing.T) {
	f := newMergeFixture(t, createProfile(`,"displayName":"New"`), createPost("one", ""), createPost("two", ""))
	own, other := f.account.Did, "did:web:x.test"
	one := `{"post":` + ownPost("one", `,"displayName":"New"`, `}`) + `}`
	two := `{"post":` + ownPost("two", `,"displayName":"New"`, `}`) + `}`
	renamed := strings.NewReplacer(`"displayName":"Old","avatar":"old"`, `"displayName":"New"`)
	for _, tc := range []struct {
		name, method string
		feed, want   []string
	}{
		{"timeline", "app.bsky.feed.getTimeline",
			[]string{feedItem("a", other, future, ""), feedItem("b", own, before, `,"reason":{"x":1}`)},
			[]string{feedItem("a", other, future, ""), two, one, feedItem("b", own, before, `,"reason":{"x":1}`)}},
		{"empty timeline", "app.bsky.feed.getTimeline", nil, []string{two, one}},
		{"timeline page that ends later", "app.bsky.feed.getTimeline",
			[]string{feedItem("b", own, before, ""), feedItem("a", other, future, "")},
			[]string{feedItem("b", own, before, ""), feedItem("a", other, future, "")}},
		{"author feed", "app.bsky.feed.getAuthorFeed",
			[]string{feedItem("b", own, before, ""), feedItem("a", other, before, "")},
			[]string{two, one, renamed.Replace(feedItem("b", own, before, "")), feedItem("a", other, before, "")}},
		{"author feed that starts with a repost", "app.bsky.feed.getAuthorFeed",
			[]string{feedItem("a", other, before, `,"reason":{"$type":"app.bsky.feed.defs#reasonRepost","by":{"did":"`+own+`"}}`)},
			[]string{two, one, feedItem("a", other, before, `,"reason":{"$type":"app.bsky.feed.defs#reasonRepost","by":{"did":"`+own+`"}}`)}},
		{"author feed that starts with a pinned post", "app.bsky.feed.getAuthorFeed",
			[]string{feedItem("b", own, before, `,"reason":{"$type":"app.bsky.feed.defs#reasonPin"}`)},
			[]string{feedItem("b", own, before, `,"reason":{"$type":"app.bsky.feed.defs#reasonPin"}`)}},
		{"somebody else's feed", "app.bsky.feed.getAuthorFeed",
			[]string{feedItem("a", other, before, ""), feedItem("b", own, before, "")},
			[]string{feedItem("a", other, before, ""), feedItem("b", own, before, "")}},
		{"empty author feed", "app.bsky.feed.getAuthorFeed", nil, nil},
		{"likes", "app.bsky.feed.getActorLikes",
			[]string{feedItem("a", other, before, ""), feedItem("b", own, before, "")},
			[]string{feedItem("a", other, before, ""), renamed.Replace(feedItem("b", own, before, ""))}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f.answers[tc.method] = `{"cursor":"c","feed":[` + strings.Join(tc.feed, ",") + `]}`
			status, header, body := f.get(t, tc.method, nil)
			checkMerged(t, status, header)
			checkJSON(t, body, f.expand(`{"cursor":"c","feed":[`+strings.Join(tc.want, ",")+`]}`))
		})
	}
}

func TestReadAfterWriteEmbeds(t *testing.T) {
	quote := func(uri string) string {
		return `{"$type":"app.bsky.embed.record","record":{"uri":"` + uri + `","cid":"x"}}`
	}
	const quoted = `{"uri":"at://did:web:x.test/app.bsky.feed.post/q","cid":"x","author":{"did":"did:web:x.test"},"record":{"text":"q"},"labels":[],"likeCount":3,"embed":{"e":1},"indexedAt":"2020"}`
	const quotedView = `{"$type":"app.bsky.embed.record#view","record":{"$type":"app.bsky.embed.record#viewRecord","uri":"at://did:web:x.test/app.bsky.feed.post/q","cid":"x","author":{"did":"did:web:x.test"},"value":{"text":"q"},"labels":[],"embeds":[{"e":1}],"indexedAt":"2020"}}`
	images := `{"$type":"app.bsky.embed.images","images":[{"image":` + image(1) + `,"alt":"a","aspectRatio":{"width":1,"height":2}},{"image":` + image(2) + `,"alt":""}]}`
	const imagesView = `{"$type":"app.bsky.embed.images#view","images":[{"thumb":"IMAGE","fullsize":"IMAGE","alt":"a","aspectRatio":{"width":1,"height":2}},{"thumb":"IMAGE","fullsize":"IMAGE","alt":""}]}`
	external := `{"$type":"app.bsky.embed.external","external":{"uri":"https://x.test","title":"t","description":"d","thumb":` + image(3) + `}}`
	const externalView = `{"$type":"app.bsky.embed.external#view","external":{"uri":"https://x.test","title":"t","description":"d","thumb":"IMAGE"}}`
	for _, tc := range []struct {
		name, embed, view string
		method, answer    string // what the AppView is asked
	}{
		{"images", images, imagesView, "", ""},
		{"external", external, externalView, "", ""},
		{"video", `{"$type":"app.bsky.embed.video","video":` + image(4) + `}`, "", "", ""},
		{"quoted post", quote("at://did:web:x.test/app.bsky.feed.post/q"), quotedView, "app.bsky.feed.getPosts", `{"posts":[` + quoted + `]}`},
		{"quoted post that is gone", quote("at://did:web:x.test/app.bsky.feed.post/q"),
			`{"$type":"app.bsky.embed.record#view","record":{"$type":"app.bsky.embed.record#viewNotFound","uri":"at://did:web:x.test/app.bsky.feed.post/q","notFound":true}}`,
			"app.bsky.feed.getPosts", `{"posts":[]}`},
		{"quoted feed", quote("at://did:web:x.test/app.bsky.feed.generator/q"),
			`{"$type":"app.bsky.embed.record#view","record":{"$type":"app.bsky.feed.defs#generatorView","uri":"u"}}`, "app.bsky.feed.getFeedGenerator", `{"view":{"uri":"u"},"isOnline":true}`},
		{"quoted list", quote("at://did:web:x.test/app.bsky.graph.list/q"),
			`{"$type":"app.bsky.embed.record#view","record":{"$type":"app.bsky.graph.defs#listView","uri":"u"}}`, "app.bsky.graph.getList", `{"list":{"uri":"u"},"items":[]}`},
		{"quoted labeler", quote("at://did:web:x.test/app.bsky.labeler.service/self"),
			`{"$type":"app.bsky.embed.record#view","record":{"$type":"app.bsky.embed.record#viewNotFound","uri":"at://did:web:x.test/app.bsky.labeler.service/self","notFound":true}}`, "", ""},
		{"quoted post with images", `{"$type":"app.bsky.embed.recordWithMedia","record":` + quote("at://did:web:x.test/app.bsky.feed.post/q") + `,"media":` + images + `}`,
			`{"$type":"app.bsky.embed.recordWithMedia#view","record":` + quotedView + `,"media":` + imagesView + `}`, "app.bsky.feed.getPosts", `{"posts":[` + quoted + `]}`},
		{"quoted post with video", `{"$type":"app.bsky.embed.recordWithMedia","record":` + quote("at://did:web:x.test/app.bsky.feed.post/q") + `,"media":{"$type":"app.bsky.embed.video","video":` + image(5) + `}}`, "", "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newMergeFixture(t, createPost("new", `,"embed":`+tc.embed))
			f.answers["app.bsky.feed.getTimeline"] = `{"feed":[]}`
			f.answers[tc.method] = tc.answer
			status, header, body := f.get(t, "app.bsky.feed.getTimeline", nil)
			checkMerged(t, status, header)
			view := `,"embed":` + tc.embed + `}`
			if tc.view != "" {
				view += `,"embed":` + tc.view
			}
			checkJSON(t, body, f.expand(`{"feed":[{"post":`+ownPost("new", "", view)+`}]}`))
			calls := f.up.take()
			if tc.method == "" {
				if len(calls) != 1 {
					t.Errorf("upstream saw %+v", calls)
				}
				return
			}
			if len(calls) != 2 || calls[1].path != "/xrpc/"+tc.method || calls[1].lxm != tc.method || calls[1].aud != "did:web:appview.test" ||
				!strings.Contains(calls[1].query, url.QueryEscape("at://did:web:x.test/")) {
				t.Errorf("upstream saw %+v", calls)
			}
		})
	}
}

func threadPost(uri, record, replies string) string {
	return `{"$type":"app.bsky.feed.defs#threadViewPost","post":{"uri":"` + uri + `","record":` + record + `}` + replies + `}`
}

func replyTo(root, parent string) string {
	return `,"reply":{"root":{"uri":"` + root + `","cid":"x"},"parent":{"uri":"` + parent + `","cid":"x"}}`
}

func TestReadAfterWriteThread(t *testing.T) {
	const root, reply, deep = "at://did:web:x.test/app.bsky.feed.post/root", "at://did:web:x.test/app.bsky.feed.post/reply", "at://did:web:x.test/app.bsky.feed.post/deep"
	f := newMergeFixture(t,
		createPost("one", replyTo(root, root)),
		createPost("two", replyTo(root, root)),
		createPost("three", replyTo(root, deep)),
		createPost("unrelated", replyTo("at://did:web:x.test/app.bsky.feed.post/y", root)),
		createPost("post", ""),
	)
	mustApply(t, f.s, f.account.Did, createPost("four", replyTo(root, "at://"+f.account.Did+"/app.bsky.feed.post/one")))

	local := func(rkey, parent, replies string) string {
		return `{"$type":"app.bsky.feed.defs#threadViewPost","post":` + ownPost(rkey, "", replyTo(root, parent)+`}`) + replies + `}`
	}
	one := local("one", root, `,"replies":[`+local("four", "at://DID/app.bsky.feed.post/one", "")+`]`)
	two, three := local("two", root, ""), local("three", deep, "")
	const placeholder = `{"$type":"app.bsky.feed.defs#notFoundPost","uri":"u","notFound":true}`
	inReply := `{"text":"r","reply":{"root":{"uri":"` + root + `"},"parent":{"uri":"` + root + `"}}}`
	for _, tc := range []struct{ name, thread, want string }{
		{"no replies", threadPost(root, `{}`, ""), threadPost(root, `{}`, `,"replies":[`+two+`,`+one+`]`)},
		{"empty replies", threadPost(root, `{}`, `,"replies":[]`), threadPost(root, `{}`, `,"replies":[`+two+`,`+one+`]`)},
		{"replies", threadPost(root, `{}`, `,"replies":[`+placeholder+`,`+threadPost(reply, inReply, `,"replies":[`+threadPost(deep, `{}`, ``)+`]`)+`]`),
			threadPost(root, `{}`, `,"replies":[`+two+`,`+one+`,`+placeholder+`,`+threadPost(reply, inReply, `,"replies":[`+threadPost(deep, `{}`, `,"replies":[`+three+`]`)+`]`)+`]`)},
		{"starting at a reply", threadPost(deep, inReply, `,"parent":`+threadPost(root, `{}`, "")+`,"replies":[ ]`), threadPost(deep, inReply, `,"parent":`+threadPost(root, `{}`, "")+`,"replies":[`+three+`]`)},
		{"another thread", threadPost(reply, `{}`, ""), threadPost(reply, `{}`, "")},
		{"not a post", placeholder, placeholder},
		{"replies of a placeholder", threadPost(root, `{}`, `,"replies":[{"$type":"x","post":{"uri":"`+deep+`"},"replies":[]}]`),
			threadPost(root, `{}`, `,"replies":[`+two+`,`+one+`,{"$type":"x","post":{"uri":"`+deep+`"},"replies":[]}]`)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f.answers["app.bsky.feed.getPostThread"] = `{"thread":` + tc.thread + `,"threadgate":{"x":1}}`
			status, header, body := f.get(t, "app.bsky.feed.getPostThread", url.Values{"uri": {root}})
			checkMerged(t, status, header)
			checkJSON(t, body, f.expand(`{"thread":`+tc.want+`,"threadgate":{"x":1}}`))
		})
	}
}

func TestReadAfterWriteThreadNotFound(t *testing.T) {
	const root = "at://did:web:x.test/app.bsky.feed.post/root"
	f := newMergeFixture(t, createPost("new", replyTo(root, root)))
	own := "at://" + f.account.Did + "/app.bsky.feed.post/"
	mustApply(t, f.s, f.account.Did, createPost("below", replyTo(root, own+"new")))
	f.status = 400
	const notFound = `{"error":"NotFound","message":"Post not found: x"}`
	f.answers["app.bsky.feed.getPostThread"] = notFound

	thread := `{"thread":{"$type":"app.bsky.feed.defs#threadViewPost","post":` + ownPost("new", "", replyTo(root, root)+`}`) +
		`,"replies":[{"$type":"app.bsky.feed.defs#threadViewPost","post":` + ownPost("below", "", replyTo(root, "at://DID/app.bsky.feed.post/new")+`}`) + `}]}}`
	for _, uri := range []string{own + "new", "at://" + f.account.Handle + "/app.bsky.feed.post/new"} {
		status, header, body := f.get(t, "app.bsky.feed.getPostThread", url.Values{"uri": {uri}, "parentHeight": {"7"}})
		checkMerged(t, status, header)
		checkJSON(t, body, f.expand(thread))
		calls := f.up.take()
		want := url.Values{"uri": {root}, "parentHeight": {"7"}, "depth": {"0"}}.Encode()
		if len(calls) != 2 || calls[1].query != want || calls[1].lxm != "app.bsky.feed.getPostThread" {
			t.Errorf("upstream saw %+v", calls)
		}
	}
	for name, uri := range map[string]string{
		"older post": own + "old", "no such post": own + "nope", "another account": "at://did:web:x.test/app.bsky.feed.post/new",
	} {
		status, header, body := f.get(t, "app.bsky.feed.getPostThread", url.Values{"uri": {uri}})
		if status != 400 || strings.TrimSpace(body) != notFound || header.Get("Atproto-Upstream-Lag") != "" {
			t.Errorf("%s: %d %s", name, status, body)
		}
	}
	// The AppView's other errors are passed on.
	f.answers["app.bsky.feed.getPostThread"] = `{"error":"Blocked","message":"x"}`
	if status, _, body := f.get(t, "app.bsky.feed.getPostThread", url.Values{"uri": {own + "new"}}); status != 400 || !strings.Contains(body, "Blocked") {
		t.Errorf("%d %s", status, body)
	}
}

// What can't be merged is passed on byte for byte, with its headers.
func TestReadAfterWritePassesThrough(t *testing.T) {
	f := newMergeFixture(t, createProfile(`,"displayName":"New"`), createPost("new", ""))
	latest := mustRepoActor(t, f.s, f.account.Did).Rev
	const feed = ` {"feed":[{"post": {"indexedAt":"2020-01-01T00:00:00.000Z"}} ] } `
	for _, tc := range []struct {
		name, rev, contentType, encoding, body string
	}{
		{"AppView is up to date", latest, "application/json", "", feed},
		{"AppView is ahead", "zzzzzzzzzzzzz", "application/json", "", feed},
		{"no rev", "", "application/json", "", feed},
		{"rev is no TID", "0", "application/json", "", feed},
		{"not JSON", f.rev, "text/plain", "", feed},
		{"truncated", f.rev, "application/json", "", feed[:len(feed)-5]},
		{"trailing data", f.rev, "application/json", "", feed + "x"},
		{"empty", f.rev, "application/json", "", ""},
		{"array", f.rev, "application/json", "", "[]"},
		{"no feed", f.rev, "application/json", "", "{}"},
		{"feed is null", f.rev, "application/json", "", `{"feed":null}`},
		{"feed item is no object", f.rev, "application/json", "", `{"feed":[1]}`},
		{"feed item has no post", f.rev, "application/json", "", `{"feed":[{}]}`},
		{"post has no time", f.rev, "application/json", "", `{"feed":[{"post":{}}]}`},
		{"broken gzip", f.rev, "application/json", "gzip", "nope"},
		{"unknown encoding", f.rev, "application/json", "br", feed},
		{"deeply nested", f.rev, "application/json", "", `{"feed":` + strings.Repeat("[", 100_000) + strings.Repeat("]", 100_000) + `}`},
		{"too large", f.rev, "application/json", "", `{"feed":[],"x":"` + strings.Repeat("x", maxUpstreamResponseBytes) + `"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f.header = http.Header{"Content-Type": {tc.contentType}, "Atproto-Content-Labelers": {"l"}}
			if tc.rev != "" {
				f.header.Set("Atproto-Repo-Rev", tc.rev)
			}
			if tc.encoding != "" {
				f.header.Set("Content-Encoding", tc.encoding)
			}
			f.answers["app.bsky.feed.getTimeline"] = tc.body
			status, header, body := f.get(t, "app.bsky.feed.getTimeline", nil)
			if status != 200 || body != tc.body || header.Get("Atproto-Upstream-Lag") != "" {
				t.Errorf("%d %v %.200q, want %.200q", status, header, body, tc.body)
			}
			for name := range f.header {
				want := f.header.Get(name)
				if name == "Content-Type" {
					want += "; charset=utf-8"
				}
				if header.Get(name) != want {
					t.Errorf("%s: %q, want %q", name, header.Get(name), want)
				}
			}
		})
	}
}

// A quoted post can't be shown if the AppView doesn't answer for it. The
// timeline still comes, without the new post.
func TestReadAfterWriteQuoteFails(t *testing.T) {
	f := newMergeFixture(t, createPost("new", `,"embed":{"$type":"app.bsky.embed.record","record":{"uri":"at://did:web:x.test/app.bsky.feed.post/q","cid":"x"}}`))
	f.answers["app.bsky.feed.getTimeline"] = `{"feed":[]}`
	f.answers["app.bsky.feed.getPosts"] = `nope`
	if status, header, body := f.get(t, "app.bsky.feed.getTimeline", nil); status != 200 || body != `{"feed":[]}` || header.Get("Atproto-Repo-Rev") != f.rev {
		t.Errorf("%d %v %s", status, header, body)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// Views are made on goroutines of their own, where a panic would end the
// process instead of the request.
func TestReadAfterWriteSurvivesAPanic(t *testing.T) {
	f := newMergeFixture(t, createPost("new", `,"embed":{"$type":"app.bsky.embed.record","record":{"uri":"at://did:web:x.test/app.bsky.feed.post/q","cid":"x"}}`))
	f.answers["app.bsky.feed.getTimeline"] = `{"feed":[]}`
	client := *f.s.proxyHTTPClient
	upstream := client.Transport
	client.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if strings.HasSuffix(r.URL.Path, "getPosts") {
			panic("boom")
		}
		return upstream.RoundTrip(r)
	})
	f.s.proxyHTTPClient = &client
	if status, _, body := f.get(t, "app.bsky.feed.getTimeline", nil); status != 200 || body != `{"feed":[]}` {
		t.Errorf("%d %s", status, body)
	}
}

func TestReadAfterWriteGzip(t *testing.T) {
	f := newMergeFixture(t, createPost("new", `,"tags":["`+strings.Repeat("x", compressThreshold)+`"]`))
	f.s.echo.Use(compress)
	f.header.Set("Content-Encoding", "gzip")
	f.answers["app.bsky.feed.getTimeline"] = gzipped(`{"feed":[]}`)
	for accept, want := range map[string]string{"br, gzip;q=0.5": "gzip", "": "identity", "br": "identity", "gzip;q=0, *": "identity", "*": "gzip", "gzip ; q=0.1": "gzip"} {
		f.auth["Accept-Encoding"] = accept
		f.up.take()
		_, header, body := f.get(t, "app.bsky.feed.getTimeline", nil)
		if got := f.up.take()[0].header.Get("Accept-Encoding"); got != want {
			t.Errorf("accepting %q, asked for %q, want %q", accept, got, want)
		}
		// This AppView compresses its answer whether it was asked to or not.
		if got := header.Get("Content-Encoding"); got != strings.TrimPrefix(want, "identity") {
			t.Errorf("accepting %q, got encoding %q", accept, got)
		}
		plain, known := decodeUpstreamBody([]byte(body), header.Get("Content-Encoding"), 1<<20)
		if !known || !strings.Contains(string(plain), `"text":"new"`) {
			t.Errorf("got %q", plain)
		}
	}
}

// If only the other kind of record is new, the body isn't looked at, but the
// client is told of the lag.
func TestReadAfterWriteNothingForThisMethod(t *testing.T) {
	f := newMergeFixture(t, createPost("new", ""))
	f.answers["app.bsky.actor.getProfile"] = "{not even JSON"
	status, header, body := f.get(t, "app.bsky.actor.getProfile", nil)
	if lag, err := strconv.Atoi(header.Get("Atproto-Upstream-Lag")); status != 200 || body != "{not even JSON" || err != nil || lag < 0 || header.Get("Atproto-Repo-Rev") != "" {
		t.Errorf("%d %v %s", status, header, body)
	}

	// A like is in none of these views.
	f = newMergeFixture(t, Op{Type: OpTypeCreate, Collection: "app.bsky.feed.like", Rkey: strPtr("a"), Record: &MarshalableMap{"$type": "app.bsky.feed.like"}})
	f.answers["app.bsky.feed.getTimeline"] = "{}"
	if _, header, body := f.get(t, "app.bsky.feed.getTimeline", nil); body != "{}" || header.Get("Atproto-Upstream-Lag") != "" || header.Get("Atproto-Repo-Rev") != f.rev {
		t.Errorf("%v %s", header, body)
	}
}

// A thread nested as deep as JSON may be takes one pass, not one per level.
func TestReadAfterWriteDeepThread(t *testing.T) {
	const root = "at://did:web:x.test/app.bsky.feed.post/root"
	f := newMergeFixture(t, createPost("new", replyTo(root, root)))
	filler := strings.Repeat("x", 1000)
	const depth = 3000
	f.answers["app.bsky.feed.getPostThread"] = `{"thread":` + strings.Repeat(`{"$type":"app.bsky.feed.defs#threadViewPost","post":{"uri":"`+root+`","record":{"t":"`+filler+`"}},"replies":[`, depth) + strings.Repeat("]}", depth) + `}`
	start := time.Now()
	_, _, body := f.get(t, "app.bsky.feed.getPostThread", url.Values{"uri": {root}})
	if took := time.Since(start); took > 5*time.Second {
		t.Errorf("took %v", took)
	}
	// The post it repeats gets its reply once, or the response would explode.
	if got := strings.Count(body, `"text":"new"`); got != 1 || !json.Valid([]byte(body)) {
		t.Errorf("merged %d times", got)
	}
}

// A long profile in a long feed would make a response of gigabytes.
func TestReadAfterWriteBoundsGrowth(t *testing.T) {
	f := newMergeFixture(t, createProfile(`,"displayName":"`+strings.Repeat("x", maxProfileField)+`"`))
	long := f
	short := newMergeFixture(t, createProfile(`,"displayName":"x"`))
	for name, tc := range map[string]struct {
		f     *mergeFixture
		items int
	}{"long name": {long, 1}, "long feed": {short, maxMergedItems + 1}} {
		body := `{"feed":[` + strings.Repeat(feedItem("b", tc.f.account.Did, before, "")+",", tc.items-1) + feedItem("b", tc.f.account.Did, before, "") + `]}`
		tc.f.answers["app.bsky.feed.getActorLikes"] = body
		if _, _, got := tc.f.get(t, "app.bsky.feed.getActorLikes", nil); got != body {
			t.Errorf("%s: %d bytes became %d", name, len(body), len(got))
		}
	}
}

// Some frameworks write array parameters with brackets.
func TestReadAfterWriteBracketParams(t *testing.T) {
	f := newMergeFixture(t)
	for _, method := range []string{"app.bsky.actor.getProfiles", "app.bsky.feed.getTimeline", "app.bsky.feed.getPostThread", "app.bsky.actor.getProfile"} {
		f.answers[method] = "{}"
	}
	for _, tc := range []struct{ query, forwarded, refused string }{
		{"app.bsky.actor.getProfiles?actors[]=did:web:a.test&actors%5B1%5D=did:web:b.test&x=1", "x=1&actors=did:web:a.test&actors=did:web:b.test", ""},
		{"app.bsky.actor.getProfiles?actors[]=a", "", `Invalid AT identifier (got "a")`},
		{"app.bsky.actor.getProfiles?actors[x]=did:web:a.test", "", `Missing required key "actors"`},
		{"app.bsky.actor.getProfiles?actors[][]=did:web:a.test", "", `Missing required key "actors"`},
		{"app.bsky.feed.getTimeline?limit[]=0", "", "integer too small (minimum 1, got 0)"},
		{"app.bsky.feed.getTimeline?limit=5&limit[]=6", "", "Expected integer value type (got [5, 6])"},
		{"app.bsky.feed.getTimeline?limit=5&cursor=a%20b%5D", "limit=5&cursor=a%20b%5D", ""},
		{"app.bsky.feed.getPostThread?uri[]=at://did:web:a.test/app.bsky.feed.post/a", "uri=at://did:web:a.test/app.bsky.feed.post/a", ""},
		{"app.bsky.actor.getProfile?actor[]=did:web:a.test", "", `Missing required key "actor"`},
	} {
		f.up.take()
		w := serve(f.s, "GET", "/xrpc/"+tc.query, "", f.auth)
		if tc.refused != "" {
			if w.Code != 400 || !strings.Contains(w.Body.String(), strings.Trim(string(quoteJSON(tc.refused)), `"`)) {
				t.Errorf("%s: %d %s", tc.query, w.Code, w.Body)
			}
			continue
		}
		if calls := f.up.take(); w.Code != 200 || len(calls) != 1 || calls[0].query != tc.forwarded {
			t.Errorf("%s: %d %s, forwarded %+v, want %s", tc.query, w.Code, w.Body, calls, tc.forwarded)
		}
	}
	req := httptest.NewRequest("GET", "/xrpc/app.bsky.feed.getTimeline", strings.NewReader("body"))
	req.Header.Set("Authorization", f.auth["Authorization"])
	w := httptest.NewRecorder()
	if f.s.echo.ServeHTTP(w, req); w.Code != 400 {
		t.Errorf("with a body: %d %s", w.Code, w.Body)
	}
}

// FuzzReadAfterWrite merges local records into arbitrary answers. The result is
// nothing, or the answer with those records in it and no other change.
func FuzzReadAfterWrite(f *testing.F) {
	const did, root, reply = "did:web:me.test", "at://did:web:x.test/app.bsky.feed.post/root", "at://did:web:x.test/app.bsky.feed.post/reply"
	local := &localRecords{
		profile: &localRecord{uri: "at://" + did + "/app.bsky.actor.profile/self", cid: "x", indexedAt: "2026-01-01T00:00:00.000Z", value: json.RawMessage(`{"displayName":"LOCAL","avatar":` + image(1) + `}`)},
	}
	for i, parent := range []string{root, reply, "at://" + did + "/app.bsky.feed.post/0"} {
		local.posts = append(local.posts, localRecord{
			uri: fmt.Sprintf("at://%s/app.bsky.feed.post/%d", did, i), cid: "LOCAL", indexedAt: fmt.Sprintf("2026-01-01T00:00:0%d.000Z", i),
			value: json.RawMessage(`{"text":"LOCAL"` + replyTo(root, parent) + `}`),
		})
	}
	v := &localViewer{
		s:      &Server{config: &config{Hostname: "pds.test"}},
		repo:   &models.RepoActor{Repo: models.Repo{Did: did}, Actor: models.Actor{Did: did, Handle: "me.test"}},
		author: func() (json.RawMessage, error) { return json.RawMessage(`{"did":"` + did + `"}`), nil },
	}
	methods := []string{"app.bsky.actor.getProfile", "app.bsky.actor.getProfiles", "app.bsky.feed.getTimeline", "app.bsky.feed.getAuthorFeed", "app.bsky.feed.getActorLikes", "app.bsky.feed.getPostThread"}
	profile := `{"did":"` + did + `","displayName":"a","banner":"b"}`
	feed := `{"feed":[` + feedItem("a", did, future, "") + `,` + feedItem("b", "did:web:x.test", before, `,"reason":{"$type":"app.bsky.feed.defs#reasonRepost","by":{"did":"`+did+`"}}`) + `]}`
	for i, body := range []string{profile, `{"profiles":[` + profile + `]}`, feed, feed, feed,
		`{"thread":` + threadPost(root, `{}`, `,"parent":{},"replies":[ {"$type":"x"}, `+threadPost(reply, `{}`, "")+`,1]`) + `}`} {
		f.Add(uint8(i), []byte(body))
	}

	// strip removes what merging adds or replaces.
	var strip func(v any) any
	strip = func(v any) any {
		switch v := v.(type) {
		case map[string]any:
			if v["did"] == did {
				for _, name := range []string{"displayName", "avatar", "description", "banner"} {
					delete(v, name)
				}
			}
			for name, value := range v {
				v[name] = strip(value)
			}
			if replies, ok := v["replies"].([]any); ok && len(replies) == 0 {
				delete(v, "replies")
			}
			return v
		case []any:
			kept := []any{}
			for _, item := range v {
				view, _ := item.(map[string]any)
				post, _ := view["post"].(map[string]any)
				if post["cid"] != "LOCAL" {
					kept = append(kept, strip(item))
				}
			}
			return kept
		}
		return v
	}
	f.Fuzz(func(t *testing.T, method uint8, sent []byte) {
		body, err := readUpstreamBody(&http.Response{Body: io.NopCloser(bytes.NewReader(sent))})
		if err != nil {
			return
		}
		original := string(body)
		merged, err := readAfterWrites[methods[int(method)%len(methods)]].merge(v, body, local)
		if string(body) != original {
			t.Fatal("the original was changed")
		}
		if err != nil || merged == nil {
			return
		}
		var got, want any
		if err := json.Unmarshal(body, &want); err != nil {
			t.Fatalf("merged into %q, which is no JSON: %v", body, err)
		}
		if strings.Contains(fmt.Sprint(want), "LOCAL") {
			return // strip would take it for ours
		}
		if err := json.Unmarshal(merged, &got); err != nil {
			t.Fatalf("merged %q\ninto %q: %v", body, merged, err)
		}
		if got, want := strip(got), strip(want); !reflect.DeepEqual(got, want) {
			t.Fatalf("merging changed\n%v to\n%v", want, got)
		}
	})
}
