package atmoscompat

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/bluesky-social/indigo/api/atproto"
	ibsky "github.com/bluesky-social/indigo/api/bsky"
	"github.com/bluesky-social/indigo/xrpc"
	"github.com/haileyok/cocoon/internal/feedgen"
	"github.com/haileyok/cocoon/internal/xrpcclient"
)

type capturedRequest struct {
	method, path, query, contentType, accept, body string
	hasAuth                                        bool
}

// recordingServer answers every request with respond and records what came
// in, minus the User-Agent (the one deliberate difference).
func recordingServer(t *testing.T, respond func(w http.ResponseWriter)) (*httptest.Server, *[]capturedRequest) {
	var got []capturedRequest
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got = append(got, capturedRequest{r.Method, r.URL.Path, r.URL.RawQuery, r.Header.Get("Content-Type"),
			r.Header.Get("Accept"), string(b), r.Header.Get("Authorization") != ""})
		respond(w)
	}))
	t.Cleanup(srv.Close)
	return srv, &got
}

// getFeedOutcome maps an error from either client the way the getFeed
// handler does: 400 for a 4xx, 400 for a non-generator, 500 otherwise.
func getFeedOutcome(did string, err error) string {
	var ie *xrpc.Error
	var ce *xrpcclient.Error
	switch {
	case errors.As(err, &ie) && ie.StatusCode >= 400 && ie.StatusCode < 500,
		errors.As(err, &ce) && ce.StatusCode >= 400 && ce.StatusCode < 500:
		return "400 lookup"
	case errors.Is(err, feedgen.ErrNotFeedGenerator), errors.Is(err, errIndigoNotGenerator):
		return "400 type"
	case err != nil:
		return "500"
	}
	return "did:" + did
}

var errIndigoNotGenerator = errors.New("indigo: not a generator")

// indigoLookup is the pre-migration handler body.
func indigoLookup(ctx context.Context, host string) (string, error) {
	cli := xrpc.Client{Host: host, Client: http.DefaultClient}
	rec, err := atproto.RepoGetRecord(ctx, &cli, "", "app.bsky.feed.generator", "did:web:owner.test", "test")
	if err != nil {
		return "", err
	}
	if rec == nil || rec.Value == nil {
		return "", errors.New("no value")
	}
	gen, ok := rec.Value.Val.(*ibsky.FeedGenerator)
	if !ok || gen == nil {
		return "", errIndigoNotGenerator
	}
	return gen.Did, nil
}

// TestGetFeedLookupWireParity serves the same response to indigo's xrpc
// client and to feedgen.Lookup, and compares the request each sent and how
// the handler would answer.
func TestGetFeedLookupWireParity(t *testing.T) {
	gen := `{"$type":"app.bsky.feed.generator","did":"did:web:feed.test","displayName":"F","createdAt":"2024-01-01T00:00:00Z"}`
	ok := `{"uri":"at://did:web:owner.test/app.bsky.feed.generator/test","cid":"bafyreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku","value":` + gen + `}`
	big := strings.Repeat(" ", 6<<20)
	type resp struct {
		status int
		body   string
	}
	for name, r := range map[string]resp{
		"ok":                    {200, ok},
		"201":                   {201, ok},
		"204 empty":             {204, ""},
		"uri null":              {200, strings.Replace(ok, `"uri":"at://did:web:owner.test/app.bsky.feed.generator/test"`, `"uri":null`, 1)},
		"top-level $type null":  {200, `{"$type":null,` + ok[1:]},
		"capitalised Value":     {200, strings.Replace(ok, `"value"`, `"Value"`, 1)},
		"trailing garbage":      {200, ok + "garbage"},
		"over 5 MiB 200":        {200, ok + big},
		"404":                   {404, `{"error":"RecordNotFound","message":"nope"}`},
		"404 non-JSON":          {404, `not json`},
		"404 over 5 MiB":        {404, `{"error":"RecordNotFound"}` + big},
		"500":                   {500, `{"error":"InternalServerError"}`},
		"429":                   {429, `{"error":"RateLimitExceeded"}`},
		"302 no location":       {302, ``},
		"value null":            {200, strings.Replace(ok, gen, "null", 1)},
		"value missing":         {200, `{"uri":"at://x"}`},
		"value not generator":   {200, strings.Replace(ok, gen, `{"$type":"app.bsky.feed.post","text":"hi","createdAt":"2024-01-01T00:00:00Z"}`, 1)},
		"value non-object":      {200, strings.Replace(ok, gen, `"x"`, 1)},
		"uri wrong type":        {200, strings.Replace(ok, `"uri":"at://did:web:owner.test/app.bsky.feed.generator/test"`, `"uri":5`, 1)},
		"cid wrong type":        {200, strings.Replace(ok, `"cid":"bafyreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku"`, `"cid":5`, 1)},
		"empty body 200":        {200, ``},
		"array body":            {200, `[]`},
		"generator did not str": {200, strings.Replace(ok, `"did":"did:web:feed.test"`, `"did":5`, 1)},
	} {
		t.Run(name, func(t *testing.T) {
			respond := func(w http.ResponseWriter) {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(r.status)
				_, _ = io.WriteString(w, r.body)
			}
			isrv, igot := recordingServer(t, respond)
			csrv, cgot := recordingServer(t, respond)
			ctx := context.Background()
			idid, ierr := indigoLookup(ctx, isrv.URL)
			cdid, cerr := feedgen.Lookup(ctx, http.DefaultClient, csrv.URL, "did:web:owner.test", "app.bsky.feed.generator", "test")
			if io, co := getFeedOutcome(idid, ierr), getFeedOutcome(cdid, cerr); io != co {
				t.Fatalf("indigo %s (%v), cocoon %s (%v)", io, ierr, co, cerr)
			}
			if fmt.Sprint(*igot) != fmt.Sprint(*cgot) {
				t.Fatalf("requests differ:\nindigo %+v\ncocoon %+v", *igot, *cgot)
			}
			var ie *xrpc.Error
			var ce *xrpcclient.Error
			if errors.As(ierr, &ie) != errors.As(cerr, &ce) || (ie != nil && ie.Error() != ce.Error()) {
				t.Fatalf("error text: indigo %v, cocoon %v", ierr, cerr)
			}
		})
	}
}

// TestGetFeedLookupDoesNotReadPastFirstValue checks the response is not read
// to EOF: an AppView that sends the record and then stalls must not hold the
// request.
func TestGetFeedLookupDoesNotReadPastFirstValue(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{"uri":"at://x","value":{"$type":"app.bsky.feed.generator","did":"did:web:feed.test"}}`)
		w.(http.Flusher).Flush()
		select {
		case <-r.Context().Done():
		case <-time.After(10 * time.Second):
		}
	}))
	defer srv.Close()
	start := time.Now()
	did, err := feedgen.Lookup(context.Background(), srv.Client(), srv.URL, "did:web:o", "app.bsky.feed.generator", "t")
	if err != nil || did != "did:web:feed.test" {
		t.Fatalf("did %q err %v", did, err)
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Fatalf("lookup waited %v for the body to end", d)
	}
}

// TestRequestCrawlWireParity compares the requestCrawl call.
func TestRequestCrawlWireParity(t *testing.T) {
	for _, status := range []int{200, 202, 204, 400, 404} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			respond := func(w http.ResponseWriter) {
				w.WriteHeader(status)
				_, _ = io.WriteString(w, `{"error":"X","message":"y"}`)
			}
			isrv, igot := recordingServer(t, respond)
			csrv, cgot := recordingServer(t, respond)
			ctx := context.Background()
			ierr := atproto.SyncRequestCrawl(ctx, &xrpc.Client{Host: isrv.URL, Client: http.DefaultClient}, &atproto.SyncRequestCrawl_Input{Hostname: "pds.example.com"})
			cerr := xrpcclient.Procedure(ctx, http.DefaultClient, csrv.URL, "com.atproto.sync.requestCrawl", map[string]string{"hostname": "pds.example.com"}, nil)
			if fmt.Sprint(*igot) != fmt.Sprint(*cgot) {
				t.Fatalf("requests differ:\nindigo %+v\ncocoon %+v", *igot, *cgot)
			}
			if (ierr == nil) != (cerr == nil) || (ierr != nil && ierr.Error() != cerr.Error()) {
				t.Fatalf("indigo %v, cocoon %v", ierr, cerr)
			}
		})
	}
}
