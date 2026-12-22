package server

import (
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

const testFeed = "at://did:web:owner.test/app.bsky.feed.generator/test"

// generatorRecord is getRecord's answer for a feed generator with value's
// members.
func generatorRecord(value string) string {
	return `{"uri":"` + testFeed + `","cid":"bafyreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku","value":{` + value + `}}`
}

func getFeedPath(feed string) string {
	return "/xrpc/app.bsky.feed.getFeed?" + url.Values{"feed": {feed}}.Encode()
}

// A failed or unusable feed generator lookup is reported, and the feed isn't
// requested without knowing whom the token is for.
func TestProxyGetFeedGeneratorLookupFailure(t *testing.T) {
	const unresolved = `{"error":"InvalidRequestError","message":"could not resolve feed did"}`
	for _, tc := range []struct {
		name   string
		status int
		body   string
		want   int
		answer string
	}{
		{"upstream server error", 500, `{"error":"InternalServerError","message":"boom"}`, 502, `{"error":"InternalServerError","message":"boom"}`},
		{"record not found", 400, `{"error":"RecordNotFound","message":"Could not locate record"}`, 400, `{"error":"RecordNotFound","message":"Could not locate record"}`},
		{"not JSON", 200, `{"uri"`, 502, `{"error":"InvalidResponse","message":"Unable to parse response payload"}`},
		{"no value", 200, `{"uri":"x"}`, 400, unresolved},
		{"not a feed generator", 200, generatorRecord(`"$type":"app.bsky.feed.post","did":"did:web:generator.test"`), 400, unresolved},
		{"generator without a DID", 200, generatorRecord(`"$type":"app.bsky.feed.generator"`), 400, unresolved},
		{"DID is not a string", 200, generatorRecord(`"$type":"app.bsky.feed.generator","did":5`), 400, unresolved},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, _, auth, up := newUpstreamServer(t, nil, func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(tc.status)
				io.WriteString(w, tc.body)
			})
			w := serve(s, "GET", getFeedPath(testFeed), "", auth)
			if w.Code != tc.want || strings.TrimSpace(w.Body.String()) != tc.answer {
				t.Errorf("got %d %s, want %d %s", w.Code, w.Body, tc.want, tc.answer)
			}
			if calls := up.take(); len(calls) != 1 || calls[0].path != "/xrpc/com.atproto.repo.getRecord" || calls[0].aud != "" {
				t.Errorf("upstream saw %+v", calls)
			}
		})
	}
}

func TestProxyGetFeedParams(t *testing.T) {
	const unresolved = `{"error":"InvalidRequestError","message":"could not resolve feed did"}`
	s, _, auth, up := newUpstreamServer(t, nil, answerJSON(generatorRecord(`"$type":"app.bsky.feed.generator","did":"did:web:generator.test"`)))
	for feed, want := range map[string]string{
		"":     `{"error":"InvalidRequest","message":"Invalid app.bsky.feed.getFeed params: Missing required key \"feed\""}`,
		"nope": `{"error":"InvalidRequest","message":"Invalid app.bsky.feed.getFeed params: Invalid at-uri (got \"nope\")"}`,
		// These name no record. The reference fails on them with a 500.
		"at://did:web:owner.test":                                          unresolved,
		"at://did:web:owner.test/app.bsky.feed.generator":                  unresolved,
		"at:space/did:plc:aaaaaaaaaaaaaaaaaaaaaaaa/com.example.space/self": unresolved,
	} {
		w := serve(s, "GET", getFeedPath(feed), "", auth)
		if w.Code != 400 || strings.TrimSpace(w.Body.String()) != want {
			t.Errorf("feed %q: %d %s, want %s", feed, w.Code, w.Body, want)
		}
	}
	if calls := up.take(); len(calls) != 0 {
		t.Errorf("upstream was called: %+v", calls)
	}
}

// The record that says whom the token is for comes from our AppView, not from
// the one the client names, which could otherwise get a token for any service.
func TestProxyGetFeedLooksUpGeneratorAtOwnAppView(t *testing.T) {
	s, _, auth, up := newUpstreamServer(t, map[string]map[string]string{
		"did:web:other.test": {"#bsky_appview": "https://203.0.113.11"},
	}, answerJSON(generatorRecord(`"$type":"app.bsky.feed.generator","did":"did:web:generator.test"`)))
	auth["atproto-proxy"] = "did:web:other.test#bsky_appview"
	if w := serve(s, "GET", getFeedPath(testFeed)+"&limit=3", "", auth); w.Code != 200 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	calls := up.take()
	if len(calls) != 2 {
		t.Fatalf("upstream saw %+v", calls)
	}
	record, feed := calls[0], calls[1]
	if record.host != "203.0.113.10" || record.path != "/xrpc/com.atproto.repo.getRecord" || record.aud != "" ||
		record.query != "collection=app.bsky.feed.generator&repo=did%3Aweb%3Aowner.test&rkey=test" {
		t.Errorf("generator lookup: %+v", record)
	}
	if feed.host != "203.0.113.11" || feed.path != "/xrpc/app.bsky.feed.getFeed" || !strings.HasSuffix(feed.query, "&limit=3") ||
		feed.aud != "did:web:generator.test" || feed.lxm != "app.bsky.feed.getFeedSkeleton" {
		t.Errorf("feed request: %+v", feed)
	}
}
