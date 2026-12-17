package xrpc

import (
	"bufio"
	"compress/gzip"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/haileyok/cocoon/internal/lexicon"
	"github.com/labstack/echo/v4"
)

// vector is a request and the reference's answer to it. testdata/oracle.mjs
// derives them from the lexicons and records the answers.
type vector struct {
	Method  string         `json:"method"`
	Path    string         `json:"path"`
	Headers map[string]any `json:"headers"`
	Body    *string        `json:"body"`
	Body64  *string        `json:"body64"`
	Status  int            `json:"status"`
	Want    string         `json:"want"`
}

func loadVectors(t testing.TB) []vector {
	t.Helper()
	f, err := os.Open("testdata/vectors.json.gz")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	z, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	var vs []vector
	if err := json.NewDecoder(z).Decode(&vs); err != nil {
		t.Fatal(err)
	}
	return vs
}

func (v vector) nsid() string {
	nsid, _, _ := strings.Cut(strings.TrimPrefix(v.Path, "/xrpc/"), "?")
	return nsid
}

// wire is the request as sent. It is written out by hand because net/http's
// client would add and drop the headers some cases are about.
func (v vector) wire(t testing.TB) string {
	body, chunked := "", false
	if v.Body != nil {
		body = *v.Body
	} else if v.Body64 != nil {
		b, err := base64.StdEncoding.DecodeString(*v.Body64)
		if err != nil {
			t.Fatal(err)
		}
		body = string(b)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%s %s HTTP/1.1\r\nHost: pds.test\r\n", v.Method, v.Path)
	for _, k := range slices.Sorted(maps.Keys(v.Headers)) {
		fmt.Fprintf(&b, "%s: %v\r\n", k, v.Headers[k])
		chunked = chunked || k == "transfer-encoding"
	}
	b.WriteString("\r\n")
	if chunked {
		if body != "" {
			fmt.Fprintf(&b, "%x\r\n%s\r\n", len(body), body)
		}
		body = "0\r\n\r\n"
	}
	b.WriteString(body)
	return b.String()
}

// echoServer serves every method in the vectors with a handler that answers
// with the input it was given.
func echoServer(t testing.TB, vs []vector) *echo.Echo {
	e := echo.New()
	e.HTTPErrorHandler = ErrorHandler
	seen := map[string]bool{}
	for _, v := range vs {
		nsid := v.nsid()
		if seen[nsid] {
			continue
		}
		seen[nsid] = true
		m := lexicon.MethodFor(nsid)
		if m == nil {
			t.Fatalf("no lexicon for %s", nsid)
		}
		Handle(e, nsid, func(c echo.Context) error {
			p, err := GetParams(c, nsid)
			if err != nil {
				return Write(c, err)
			}
			out := map[string]any{"params": p.All()}
			if m.HasSchema() {
				b, err := ReadBody(c, nsid)
				if err != nil {
					return Write(c, err)
				}
				out["input"] = json.RawMessage(b.JSON())
			}
			return c.JSON(200, out)
		})
	}
	CompleteRoutes(e)
	return e
}

// tolerated are content types for which this package knowingly answers
// differently. Its body parser does not recognize the first three, so the
// reference passes over a body its own check let through and then reports
// every property missing. And it decodes UTF-7, which no client should send.
var tolerated = []string{"application/json;", "json", "application/json; charset", "application/json; charset=utf-7"}

// TestAgainstReference replays requests derived from the lexicons and checks
// that every answer is the one the reference's xrpc-server gave: missing,
// null, wrong-type, badly formatted and out-of-range values for each property
// of each method, plus content types, encodings and broken JSON.
func TestAgainstReference(t *testing.T) {
	vs := loadVectors(t)
	if len(vs) < 5000 {
		t.Fatalf("only %d vectors", len(vs))
	}
	srv := httptest.NewServer(echoServer(t, vs))
	defer srv.Close()
	conn, err := net.Dial("tcp", srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { conn.Close() }()
	br := bufio.NewReader(conn)
	failed := 0
	for i, v := range vs {
		wire := v.wire(t)
		if _, err := io.WriteString(conn, wire); err != nil {
			t.Fatalf("vector %d: %v", i, err)
		}
		res, err := http.ReadResponse(br, &http.Request{Method: v.Method})
		if err != nil {
			t.Fatalf("vector %d: %v\n%.300s", i, err, wire)
		}
		b, err := io.ReadAll(res.Body)
		if err != nil {
			t.Fatalf("vector %d: %v", i, err)
		}
		if res.Close {
			conn.Close()
			if conn, err = net.Dial("tcp", srv.Listener.Addr().String()); err != nil {
				t.Fatal(err)
			}
			br = bufio.NewReader(conn)
		}
		if res.StatusCode == v.Status && sameAnswer(v, string(b)) {
			continue
		}
		if t, _ := v.Headers["content-type"].(string); slices.Contains(tolerated, t) {
			continue
		}
		failed++
		if failed <= 25 {
			t.Errorf("vector %d\n%.400s\n got %d %.400s\nwant %d %.400s", i, wire, res.StatusCode, b, v.Status, v.Want)
		}
	}
	if failed > 0 {
		t.Errorf("%d of %d vectors differ", failed, len(vs))
	}
}

func sameAnswer(v vector, got string) bool {
	if v.Status != 200 {
		return got == v.Want
	}
	// The reference re-encodes bytes on the way out, and long bodies are not
	// recorded.
	if v.Want == "" || strings.Contains(v.Want, "$bytes") {
		return true
	}
	var a, b any
	if json.Unmarshal([]byte(got), &a) != nil || json.Unmarshal([]byte(v.Want), &b) != nil {
		return false
	}
	// The reference also hands its handlers the parameters it does not know.
	if params, ok := b.(map[string]any)["params"].(map[string]any); ok {
		m := lexicon.MethodFor(v.nsid())
		maps.DeleteFunc(params, func(name string, _ any) bool { return !m.HasParam(name) })
	}
	return reflect.DeepEqual(a, b)
}
