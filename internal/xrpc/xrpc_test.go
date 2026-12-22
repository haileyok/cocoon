package xrpc

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"github.com/labstack/echo/v4"
)

func newContext(method, target, body string) (echo.Context, *httptest.ResponseRecorder) {
	r := httptest.NewRequest(method, target, strings.NewReader(body))
	if body != "" {
		r.Header.Set("Content-Type", "application/json")
	}
	rec := httptest.NewRecorder()
	return echo.New().NewContext(r, rec), rec
}

// TestErrorsAlwaysHaveAMessage checks the body of every writer, and that an
// empty name or message is filled in from the status.
func TestErrorsAlwaysHaveAMessage(t *testing.T) {
	for _, tc := range []struct {
		write  func(echo.Context) error
		status int
		want   string
	}{
		{func(e echo.Context) error { return Fail(e, 400, "", "") }, 400, `{"error":"InvalidRequest","message":"Invalid Request"}`},
		{func(e echo.Context) error { return Fail(e, 400, "HandleNotFound", "") }, 400, `{"error":"HandleNotFound","message":"Invalid Request"}`},
		{func(e echo.Context) error { return Fail(e, 401, "", "Invalid did or password") }, 401, `{"error":"AuthenticationRequired","message":"Invalid did or password"}`},
		{func(e echo.Context) error { return Fail(e, 200, "", "") }, 500, `{"error":"InternalServerError","message":"Internal Server Error"}`},
		{func(e echo.Context) error { return InvalidRequest(e, `<b> "é"`+"\u2028") }, 400, `{"error":"InvalidRequest","message":"<b> \"é\"` + "\u2028" + `"}`},
		{AuthMissing, 401, `{"error":"AuthMissing","message":"Authentication Required"}`},
		{ExpiredToken, 400, `{"error":"ExpiredToken","message":"Token has expired"}`},
		{func(e echo.Context) error { return InvalidToken(e, "Bad token scope") }, 400, `{"error":"InvalidToken","message":"Bad token scope"}`},
		{func(e echo.Context) error { return InternalError(e, errors.New("secret")) }, 500, `{"error":"InternalServerError","message":"Internal Server Error"}`},
		{func(e echo.Context) error { return Fail(e, 500, "", "secret") }, 500, `{"error":"InternalServerError","message":"Internal Server Error"}`},
		{func(e echo.Context) error { return Write(e, errors.New("secret")) }, 500, `{"error":"InternalServerError","message":"Internal Server Error"}`},
		{func(e echo.Context) error { return Write(e, fmt.Errorf("secret: %w", ErrInvalidRequest("no"))) }, 400, `{"error":"InvalidRequest","message":"no"}`},
	} {
		e, rec := newContext("GET", "/xrpc/a.b.c", "")
		if err := tc.write(e); err != nil {
			t.Fatal(err)
		}
		if rec.Code != tc.status || rec.Body.String() != tc.want {
			t.Errorf("got %d %s, want %d %s", rec.Code, rec.Body, tc.status, tc.want)
		}
		if ct := rec.Header().Get("Content-Type"); ct != "application/json; charset=utf-8" {
			t.Errorf("content type %q", ct)
		}
		if cl := rec.Header().Get("Content-Length"); cl != fmt.Sprint(len(tc.want)) {
			t.Errorf("content length %s for %d bytes", cl, len(tc.want))
		}
	}
}

// TestErrorHandler checks what becomes of errors that handlers and echo
// return rather than write.
func TestErrorHandler(t *testing.T) {
	e := echo.New()
	e.HTTPErrorHandler = ErrorHandler
	e.GET("/xrpc/a.b.internal", func(echo.Context) error { return errors.New("pq: secret table") })
	e.GET("/xrpc/a.b.typed", func(echo.Context) error { return fmt.Errorf("x: %w", NewError(403, "ScopeMissingError", "no")) })
	e.GET("/xrpc/a.b.echo", func(echo.Context) error { return echo.NewHTTPError(http.StatusForbidden, "go away") })
	e.GET("/xrpc/a.b.body", func(echo.Context) error {
		return echo.NewHTTPError(401, map[string]any{"error": "AccountTakedown", "message": "Account has been taken down"})
	})
	e.GET("/xrpc/a.b.echo5xx", func(echo.Context) error { return echo.NewHTTPError(503, "secret host") })
	e.POST("/xrpc/a.b.bind", func(c echo.Context) error {
		var v struct{ N int }
		return c.Bind(&v)
	})
	oauthErr := error(nil)
	e.POST("/oauth/token", func(echo.Context) error { return oauthErr })
	e.GET("/xrpc/a.b.written", func(c echo.Context) error {
		c.String(200, "fine")
		return errors.New("late")
	})
	for _, tc := range []struct {
		method, path string
		status       int
		want         string
	}{
		{"GET", "/xrpc/a.b.internal", 500, `{"error":"InternalServerError","message":"Internal Server Error"}`},
		{"GET", "/xrpc/a.b.typed", 403, `{"error":"ScopeMissingError","message":"no"}`},
		{"GET", "/xrpc/a.b.echo", 403, `{"error":"Forbidden","message":"go away"}`},
		{"GET", "/xrpc/a.b.body", 401, `{"error":"AccountTakedown","message":"Account has been taken down"}`},
		{"GET", "/xrpc/a.b.echo5xx", 500, `{"error":"InternalServerError","message":"Internal Server Error"}`},
		{"POST", "/xrpc/a.b.bind", 400, `{"error":"InvalidRequest","message":"Bad Request"}`},
		{"GET", "/xrpc/a.b.written", 200, "fine"},
		{"PUT", "/xrpc/a.b.typed", 400, `{"error":"InvalidRequest","message":"XRPC requests only supports GET and POST"}`},
		{"GET", "/xrpc/", 400, `{"error":"InvalidRequest","message":"invalid xrpc path"}`},
		{"GET", "/nowhere", 404, `{"error":"NotFound","message":"Not Found"}`},
	} {
		r := httptest.NewRequest(tc.method, tc.path, strings.NewReader(`{"N":"x"}`))
		r.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		e.ServeHTTP(rec, r)
		if rec.Code != tc.status || rec.Body.String() != tc.want {
			t.Errorf("%s %s: got %d %s, want %d %s", tc.method, tc.path, rec.Code, rec.Body, tc.status, tc.want)
		}
	}

	// The OAuth provider's endpoints have errors of their own form.
	for _, tc := range []struct {
		err    error
		status int
		want   string
	}{
		{errors.New("pq: secret table"), 500, `{"error":"server_error","error_description":"Server error"}`},
		{NewError(503, "", "secret host"), 503, `{"error":"server_error","error_description":"Server error"}`},
		{NewError(413, "PayloadTooLargeError", "request entity too large"), 413, `{"error":"invalid_request","error_description":"request entity too large"}`},
		{NewError(400, "invalid_grant", "Invalid code"), 400, `{"error":"invalid_grant","error_description":"Invalid code"}`},
		{echo.NewHTTPError(http.StatusForbidden, "go away"), 403, `{"error":"invalid_request","error_description":"go away"}`},
	} {
		oauthErr = tc.err
		rec := httptest.NewRecorder()
		e.ServeHTTP(rec, httptest.NewRequest("POST", "/oauth/token", nil))
		if rec.Code != tc.status || rec.Body.String() != tc.want || rec.Header().Get("Content-Type") != "application/json" {
			t.Errorf("OAuth, %v: got %d %s %v, want %d %s", tc.err, rec.Code, rec.Body, rec.Header(), tc.status, tc.want)
		}
	}
}

// TestClientGone checks that a failure nobody is left to hear of is a 499.
func TestClientGone(t *testing.T) {
	e, rec := newContext("GET", "/xrpc/a.b.c", "")
	ctx, cancel := context.WithCancel(e.Request().Context())
	cancel()
	e.SetRequest(e.Request().WithContext(ctx))
	InternalError(e, context.Canceled)
	if rec.Code != StatusClientClosedRequest {
		t.Fatalf("status %d", rec.Code)
	}
}

// TestHandleOrder checks that parameters are judged before authentication, a
// surplus body after it, and that the wrong verb gets to neither.
func TestHandleOrder(t *testing.T) {
	e := echo.New()
	deny := func(next echo.HandlerFunc) echo.HandlerFunc {
		return func(c echo.Context) error {
			if c.Request().Header.Get("Authorization") == "" {
				return AuthMissing(c)
			}
			return next(c)
		}
	}
	ok := func(c echo.Context) error { return c.String(200, "ok") }
	Handle(e, "com.atproto.repo.listMissingBlobs", ok, deny)
	Handle(e, "com.atproto.server.activateAccount", ok, deny)
	e.Any("/xrpc/*", func(c echo.Context) error { return c.String(200, "proxied") })
	CompleteRoutes(e)
	for _, tc := range []struct {
		method, path, body string
		auth               bool
		status             int
		want               string
	}{
		{"GET", "com.atproto.repo.listMissingBlobs?limit=0", "", false, 400, "integer too small (minimum 1, got 0)"},
		{"GET", "com.atproto.repo.listMissingBlobs", "{}", false, 401, "AuthMissing"},
		{"GET", "com.atproto.repo.listMissingBlobs", "{}", true, 400, "A request body was provided when none was expected"},
		{"GET", "com.atproto.repo.listMissingBlobs", "", true, 200, "ok"},
		{"HEAD", "com.atproto.repo.listMissingBlobs", "", true, 200, ""},
		{"POST", "com.atproto.repo.listMissingBlobs", "", true, 400, "Incorrect HTTP method (POST) expected GET"},
		{"GET", "com.atproto.server.activateAccount", "", true, 400, "Incorrect HTTP method (GET) expected POST"},
		{"HEAD", "com.atproto.server.activateAccount", "", true, 400, ""},
		{"POST", "com.atproto.server.activateAccount", "{}", true, 400, "A request body was provided when none was expected"},
		{"POST", "com.atproto.server.activateAccount", "", true, 200, "ok"},
	} {
		r := httptest.NewRequest(tc.method, "/xrpc/"+tc.path, strings.NewReader(tc.body))
		if tc.auth {
			r.Header.Set("Authorization", "x")
		}
		rec := httptest.NewRecorder()
		e.ServeHTTP(rec, r)
		if rec.Code != tc.status || !strings.Contains(rec.Body.String(), tc.want) {
			t.Errorf("%s %s: got %d %s, want %d %s", tc.method, tc.path, rec.Code, rec.Body, tc.status, tc.want)
		}
	}
}

func TestParamsAccessors(t *testing.T) {
	e, _ := newContext("GET", "/xrpc/com.atproto.sync.getBlocks?did=did:plc:abc&cids=bafyreidfayvfuwqa7qlnopdjiqrxzs6blmoeu4rujcjtnci5beludirz2a&cids=bafyreidfayvfuwqa7qlnopdjiqrxzs6blmoeu4rujcjtnci5beludirz2a", "")
	p, err := GetParams(e, "com.atproto.sync.getBlocks")
	if err != nil {
		t.Fatal(err)
	}
	if p.String("did") != "did:plc:abc" || len(p.Strings("cids")) != 2 {
		t.Fatalf("got %q %q", p.String("did"), p.Strings("cids"))
	}
	for name, get := range map[string]func(){
		"undeclared": func() { p.String("didd") },
		"wrong type": func() { p.Int("did") },
		"not a list": func() { p.Strings("did") },
	} {
		func() {
			defer func() {
				if recover() == nil {
					t.Errorf("%s: no panic", name)
				}
			}()
			get()
		}()
	}

	e, _ = newContext("GET", "/xrpc/com.atproto.repo.listRecords?repo=a.test&collection=a.b.c&reverse=true", "")
	if p, err = GetParams(e, "com.atproto.repo.listRecords"); err != nil {
		t.Fatal(err)
	}
	if p.Int("limit") != 50 || !p.Bool("reverse") || p.String("cursor") != "" {
		t.Fatalf("limit %d, reverse %v, cursor %q", p.Int("limit"), p.Bool("reverse"), p.String("cursor"))
	}
}

func TestBind(t *testing.T) {
	type write struct {
		Type  string          `json:"$type"`
		Rkey  *string         `json:"rkey"`
		Value json.RawMessage `json:"value"`
	}
	type input struct {
		Repo     string  `json:"repo"`
		Validate *bool   `json:"validate"`
		Writes   []write `json:"writes"`
		Swap     *string `json:"swapCommit"`
		Ignored  string  `json:"-"`
	}
	e, _ := newContext("POST", "/", ` {"repo":"a.test","REPO":"b.test","validate":false,"writes":[
		{"$type":"com.atproto.repo.applyWrites#create","collection":"a.b.c","rkey":"k\u00e9y","value":{"a": 1 }}]} `)
	var in input
	if err := Bind(e, "com.atproto.repo.applyWrites", &in); err == nil {
		t.Fatal("accepted a bad record key")
	} else if want := `Invalid record key (got "kéy") at $.writes[0].rkey`; !strings.Contains(err.Error(), want) {
		t.Fatalf("got %v, want %s", err, want)
	}
	e, _ = newContext("POST", "/", ` {"repo":"a.test","REPO":"b.test","validate":false,"writes":[
		{"$type":"com.atproto.repo.applyWrites#create","collection":"a.b.c","rkey":"k\u0065y","value":{"a": 1 }}]} `)
	if err := Bind(e, "com.atproto.repo.applyWrites", &in); err != nil {
		t.Fatal(err)
	}
	no, key := false, "key"
	want := input{Repo: "a.test", Validate: &no, Writes: []write{{"com.atproto.repo.applyWrites#create", &key, json.RawMessage(`{"a": 1 }`)}}}
	if !reflect.DeepEqual(in, want) {
		t.Fatalf("got %+v, want %+v", in, want)
	}
}

func TestBindLimit(t *testing.T) {
	body := `{"identifier":"` + strings.Repeat("a", 200) + `","password":"p"}`
	var in struct{}
	e, _ := newContext("POST", "/", body)
	err := Bind(e, "com.atproto.server.createSession", &in, Limit(int64(len(body)-1)))
	if want := "PayloadTooLargeError: request entity too large"; err == nil || err.Error() != want {
		t.Fatalf("got %v, want %s", err, want)
	}
	e, _ = newContext("POST", "/", body)
	if err := Bind(e, "com.atproto.server.createSession", &in, Limit(int64(len(body)))); err != nil {
		t.Fatal(err)
	}
}

// TestPaths checks which paths name a method, and that a name in another case
// reaches the method with its canonical path but the URI the client signed.
func TestPaths(t *testing.T) {
	e := echo.New()
	e.HTTPErrorHandler = ErrorHandler
	e.GET("/xrpc/_health", func(c echo.Context) error { return c.String(200, "healthy") })
	Handle(e, "com.atproto.server.describeServer", func(c echo.Context) error {
		return c.String(200, c.Request().URL.Path+" "+OriginalURI(c))
	})
	e.GET("/xrpc/*", func(c echo.Context) error { return c.String(200, "proxied "+c.Request().URL.Path) })
	CompleteRoutes(e)
	const bad = `{"error":"InvalidRequest","message":"invalid xrpc path"}`
	for _, tc := range []struct {
		method, path string
		status       int
		want         string
	}{
		{"GET", "/xrpc/com.atproto.server.describeServer", 200, "/xrpc/com.atproto.server.describeServer /xrpc/com.atproto.server.describeServer"},
		{"GET", "/xrpc/com.atproto.server.DescribeServer?a=1", 200, "/xrpc/com.atproto.server.describeServer /xrpc/com.atproto.server.DescribeServer?a=1"},
		{"POST", "/xrpc/com.atproto.server.DESCRIBESERVER", 400, `{"error":"InvalidRequest","message":"Incorrect HTTP method (POST) expected GET"}`},
		{"GET", "/xrpc/app.bsky.feed.getTimeline", 200, "proxied /xrpc/app.bsky.feed.getTimeline"},
		{"HEAD", "/xrpc/app.bsky.feed.getTimeline", 200, "proxied /xrpc/app.bsky.feed.getTimeline"},
		{"GET", "/xrpc/app.Bsky.feed.getTimeline", 200, "proxied /xrpc/app.Bsky.feed.getTimeline"},
		{"PUT", "/xrpc/app.bsky.feed.getTimeline", 400, `{"error":"InvalidRequest","message":"XRPC requests only supports GET and POST"}`},
		{"GET", "/xrpc/_health", 200, "healthy"},
		{"HEAD", "/xrpc/_health", 200, "healthy"},
		{"GET", "/xrpc/", 400, bad},
		{"GET", "/xrpc", 404, `{"error":"NotFound","message":"Not Found"}`},
		{"POST", "/xrpc?a=1", 404, `{"error":"NotFound","message":"Not Found"}`},
		{"GET", "/xrpc//", 400, bad},
		{"GET", "/xrpc/_health/", 200, "healthy"},
		{"POST", "/xrpc/_health", 400, bad},
		{"PUT", "/xrpc/_health", 400, bad},
		{"GET", "/xrpc/com.atproto.server.describeServer/?a=1", 200, "/xrpc/com.atproto.server.describeServer /xrpc/com.atproto.server.describeServer/?a=1"},
		{"GET", "/xrpc/com.atproto.server.describeServer//", 400, bad},
		{"GET", "/xrpc/app.bsky.feed.getTimeline/", 200, "proxied /xrpc/app.bsky.feed.getTimeline"},
		{"GET", "/xrpc/a", 400, bad},
		{"GET", "/xrpc/com.atproto.server.describeServer/x", 400, bad},
		{"GET", "/xrpc/com.atproto.server%2edescribeServer", 400, bad},
		{"GET", "/xrpc/com.atproto.server.describeServer.", 400, bad},
		{"GET", "/xrpc/com..atproto", 400, bad},
		{"GET", "/xrpc/com.atproto.%C5%BFerver.describeServer", 400, bad},
	} {
		rec := httptest.NewRecorder()
		e.ServeHTTP(rec, httptest.NewRequest(tc.method, tc.path, nil))
		if rec.Code != tc.status || rec.Body.String() != tc.want {
			t.Errorf("%s %s: got %d %s, want %d %s", tc.method, tc.path, rec.Code, rec.Body, tc.status, tc.want)
		}
	}
}

// TestJSONSerializer checks JSON responses against what express sends for the
// same bodies: the ETag is the one the npm package gives.
func TestJSONSerializer(t *testing.T) {
	const charset = "application/json; charset=utf-8"
	e := echo.New()
	e.JSONSerializer = JSONSerializer{}
	e.HTTPErrorHandler = ErrorHandler
	status := 200
	h := func(c echo.Context) error { return c.JSON(status, map[string]string{"a": "<b>&"}) }
	e.GET("/xrpc/a.b", h)
	e.POST("/xrpc/a.b", h)
	e.GET("/oauth/jwks", h)
	e.GET("/ld", func(c echo.Context) error {
		c.Response().Header().Set("Content-Type", "application/ld+json")
		return h(c)
	})
	e.GET("/bad", func(c echo.Context) error { return c.JSON(200, func() {}) })
	const body, tag = `{"a":"<b>&"}`, `W/"c-aJzq1XpKfJyKMkpzCARYytK8xCg"`
	type headers map[string]string
	for _, tc := range []struct {
		name, method, path string
		header             headers
		status, wantStatus int
		contentType, etag  string
	}{
		{"plain", "GET", "/xrpc/a.b", nil, 200, 200, charset, tag},
		{"post", "POST", "/xrpc/a.b", headers{"If-None-Match": "*"}, 200, 200, charset, tag},
		{"error", "GET", "/xrpc/a.b", headers{"If-None-Match": "*"}, 400, 400, charset, tag},
		{"oauth", "GET", "/oauth/jwks", headers{"If-None-Match": "*"}, 200, 200, "application/json", ""},
		{"own type", "GET", "/ld", nil, 200, 200, "application/ld+json", tag},
		{"same tag", "GET", "/xrpc/a.b", headers{"If-None-Match": tag}, 200, 304, "", tag},
		{"one of several, strong", "GET", "/xrpc/a.b", headers{"If-None-Match": `"x", ` + tag[2:]}, 200, 304, "", tag},
		{"any", "GET", "/xrpc/a.b", headers{"If-None-Match": "*"}, 200, 304, "", tag},
		{"another tag", "GET", "/xrpc/a.b", headers{"If-None-Match": `W/"c-x"`}, 200, 200, charset, tag},
		{"reload", "GET", "/xrpc/a.b", headers{"If-None-Match": tag, "Cache-Control": "max-age=0, No-Cache"}, 200, 200, charset, tag},
		{"unencodable", "GET", "/bad", nil, 200, 500, charset, `W/"41-PDrLQG9BpCN547AVB5jtYl3RBt8"`},
	} {
		status = tc.status
		req := httptest.NewRequest(tc.method, tc.path, nil)
		for k, v := range tc.header {
			req.Header.Set(k, v)
		}
		rec := httptest.NewRecorder()
		e.ServeHTTP(rec, req)
		want := body
		switch tc.wantStatus {
		case 304:
			want = ""
		case 500:
			want = `{"error":"InternalServerError","message":"Internal Server Error"}`
		}
		length := strconv.Itoa(len(want))
		if want == "" {
			length = ""
		}
		if h := rec.Header(); rec.Code != tc.wantStatus || rec.Body.String() != want || h.Get("Content-Type") != tc.contentType ||
			h.Get("ETag") != tc.etag || h.Get("Content-Length") != length {
			t.Errorf("%s: %d %q %v", tc.name, rec.Code, rec.Body, h)
		}
	}
}

// Whoever reads the query after the parameters were checked sees what
// GetParams returns, in the middleware behind the check as in the handler.
func TestQueryParamAgreesWithGetParams(t *testing.T) {
	const nsid, did = "com.atproto.sync.getLatestCommit", "did:plc:ewvi7nxzyoun6zhxrhs64oiz"
	var checked, served string
	e := echo.New()
	Handle(e, nsid, func(c echo.Context) error {
		p, err := GetParams(c, nsid)
		if err != nil {
			return Write(c, err)
		}
		served = p.String("did")
		return c.String(200, OriginalURI(c))
	}, func(next echo.HandlerFunc) echo.HandlerFunc {
		return func(c echo.Context) error {
			checked = c.QueryParam("did")
			return next(c)
		}
	})
	CompleteRoutes(e)
	for _, q := range []string{
		"did=" + did, "did=&did=" + did, "did&did=" + did, "did=" + did + "&did=", "&&did=" + did + "&",
		"%64id=" + did, "did=&%64id=" + did, "=x&did=" + did, "did=" + did + "&other=a;b",
	} {
		checked, served = "", ""
		w := httptest.NewRecorder()
		target := "/xrpc/" + nsid + "?" + q
		e.ServeHTTP(w, httptest.NewRequest(http.MethodGet, target, nil))
		if w.Code != 200 || checked != did || served != did {
			t.Errorf("%s: %d, checked %q, served %q", q, w.Code, checked, served)
		}
		if got := w.Body.String(); got != target {
			t.Errorf("the client asked for %s, not %s", target, got)
		}
	}
}

// What is outside a handler knows only echo's errors. An *Error has to be an
// answer by the time it gets there.
func TestReturnedErrorIsAnswered(t *testing.T) {
	const nsid = "com.atproto.server.describeServer"
	for want, returned := range map[int]error{400: ErrInvalidRequest("no"), 404: fmt.Errorf("wrapped: %w", NewError(404, "", "")), 0: errors.New("plain")} {
		e := echo.New()
		var status int
		e.Use(func(next echo.HandlerFunc) echo.HandlerFunc {
			return func(c echo.Context) error {
				if err := next(c); err == nil {
					status = c.Response().Status
				}
				return nil
			}
		})
		Handle(e, nsid, func(echo.Context) error { return returned })
		e.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/xrpc/"+nsid, nil))
		if status != want {
			t.Errorf("%v: answered %d, want %d", returned, status, want)
		}
	}
}

// What the reference makes of a content type (mime-types' contentType, which
// takes one without a slash for a file extension).
func TestCheckEncoding(t *testing.T) {
	const missing = "Request encoding (Content-Type) required but not provided"
	for header, want := range map[string]string{
		"application/json":                "",
		"application/json; charset=utf-8": "",
		"json":                            "",
		"application":                     "Wrong request encoding (Content-Type): application/x-ms-application",
		"Application/JSON":                "Wrong request encoding (Content-Type): Application/JSON",
		"text/plain":                      "Wrong request encoding (Content-Type): text/plain",
		"nonsense":                        missing,
		"":                                missing,
	} {
		r := httptest.NewRequest("POST", "/", strings.NewReader("{}"))
		r.Header.Set("Content-Type", header)
		_, err := CheckEncoding(r, "application/json")
		if got := ""; err != nil {
			if got = err.(*Error).Message; got != want {
				t.Errorf("%q: %q, want %q", header, got, want)
			}
		} else if want != "" {
			t.Errorf("%q: accepted, want %q", header, want)
		}
	}
}
