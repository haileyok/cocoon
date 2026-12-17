package server

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// Whatever the reference accepts has to get through. Node counts the URL and the
// names and values of headers, up to 16383 bytes in up to 1000 headers, and not
// what separates them. Go counts everything, so the requests that come closest to
// our limit are those with the most headers. The reference was sent the same
// requests: it took these, and refused any that counted one byte or header more.
func TestRequestHeaderLimits(t *testing.T) {
	srv := httptest.NewUnstartedServer(nil)
	srv.Config = newHTTPServer("", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n, _ := io.Copy(io.Discard, r.Body)
		fmt.Fprintf(w, "%d", n)
	}))
	srv.Start()
	defer srv.Close()

	send := func(t *testing.T, requests ...string) []*http.Response {
		t.Helper()
		conn, err := net.Dial("tcp", srv.Listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(20 * time.Second))
		go func() { _, _ = io.WriteString(conn, strings.Join(requests, "")) }()
		var answers []*http.Response
		for r := bufio.NewReader(conn); len(answers) < len(requests); {
			resp, err := http.ReadResponse(r, nil)
			if err != nil {
				t.Fatal(err)
			}
			b, _ := io.ReadAll(resp.Body)
			resp.Body = io.NopCloser(strings.NewReader(string(b)))
			answers = append(answers, resp)
		}
		return answers
	}

	// most is a request of which Node would count this many bytes, with this many
	// headers besides Host. The first of them fills it up.
	most := func(method string, counted, headers int, rest string) string {
		used := len("/") + len("Host") + len("x") + len("Long") + (headers-1)*len("a")
		return method + " / HTTP/1.1\r\nHost: x\r\nLong: " + strings.Repeat("v", counted-used) + "\r\n" +
			strings.Repeat("a: \r\n", headers-1) + rest
	}
	const body = 100_000
	for _, tt := range []struct {
		name, request string
		want          int
	}{
		{"longest URL", "GET /?" + strings.Repeat("u", 16383-7) + " HTTP/1.1\r\nHost: x\r\n\r\n", 200},
		{"longest header", most("GET", 16383, 1, "\r\n"), 200},
		{"most headers, all that fits", most("OPTIONS", 16383, 999, "\r\n"), 200},
		{"most headers, then a body", most("POST", 16383-len("Content-Length100000"), 998, fmt.Sprintf("Content-Length: %d\r\n\r\n", body)) + strings.Repeat("b", body), 200},
		{"too many headers", most("GET", 2000, 1000, "\r\n"), 431},
		{"long URL", "GET /account/signin?client_id=" + strings.Repeat("u", 32<<10) + " HTTP/1.1\r\nHost: x\r\n\r\n", 431},
		{"long header", most("GET", 32<<10, 1, "\r\n"), 431},
	} {
		t.Run(tt.name, func(t *testing.T) {
			resp := send(t, tt.request)[0]
			if resp.StatusCode != tt.want {
				t.Fatalf("status %d, want %d", resp.StatusCode, tt.want)
			}
			if b, _ := io.ReadAll(resp.Body); strings.Contains(tt.request, "POST") && string(b) != fmt.Sprint(body) {
				t.Errorf("handler read %s bytes of the body, want %d", b, body)
			}
		})
	}

	t.Run("each request of a connection has its own limit", func(t *testing.T) {
		for i, resp := range send(t, most("GET", 16383, 999, "\r\n"), most("GET", 16383, 999, "\r\n"), most("GET", 16383, 999, "\r\n")) {
			if resp.StatusCode != 200 {
				t.Errorf("request %d: status %d", i+1, resp.StatusCode)
			}
		}
	})
}
