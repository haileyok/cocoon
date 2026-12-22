package atmoscompat

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/bluesky-social/indigo/api/atproto"
	"github.com/bluesky-social/indigo/xrpc"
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
