package server

import (
	"net/http/httptest"
	"testing"
)

// The server's plain text pages have the headers that the reference's express
// gives a string.
func TestPlainTextAnswers(t *testing.T) {
	s := newRoutedTestServer(t)
	account := s.createTestAccount(t, "alice."+testHostname)
	get := func(host, path, have string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("GET", path, nil)
		r.Host = host
		if have != "" {
			r.Header.Set("If-None-Match", have)
		}
		w := httptest.NewRecorder()
		s.echo.ServeHTTP(w, r)
		return w
	}
	const plain = "text/plain; charset=utf-8"
	for _, tc := range []struct {
		host, path        string
		status            int
		contentType, body string // "" is any
	}{
		{testHostname, "/", 200, plain, ""},
		{testHostname, "/robots.txt", 200, plain, ""},
		{testHostname, "/.well-known/atproto-did", 200, plain, s.config.Did},
		{account.Handle, "/.well-known/atproto-did", 200, plain, account.Did},
		{"nobody." + testHostname, "/.well-known/atproto-did", 404, "text/html; charset=utf-8", "User not found"},
		{"elsewhere.example", "/.well-known/atproto-did", 404, "text/html; charset=utf-8", "User not found"},
	} {
		w := get(tc.host, tc.path, "")
		h := w.Header()
		if w.Code != tc.status || h.Get("Content-Type") != tc.contentType || tc.body != "" && w.Body.String() != tc.body || h.Get("ETag") == "" {
			t.Errorf("%s%s: %d %q %v", tc.host, tc.path, w.Code, w.Body, h)
		}
		again := get(tc.host, tc.path, h.Get("ETag"))
		if want := map[int]int{200: 304, 404: 404}[tc.status]; again.Code != want {
			t.Errorf("%s%s with its ETag: %d, want %d", tc.host, tc.path, again.Code, want)
		}
	}
}
