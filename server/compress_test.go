package server

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/klauspost/compress/gzip"
	"github.com/labstack/echo/v4"
)

// compressTestServer serves h over HTTP behind compress.
func compressTestServer(t testing.TB, h echo.HandlerFunc) string {
	e := echo.New()
	e.HideBanner = true
	e.Use(compress)
	e.Any("/*", h)
	srv := httptest.NewServer(e)
	t.Cleanup(srv.Close)
	return srv.URL
}

// rawClient leaves Accept-Encoding and the response's encoding alone.
var rawClient = &http.Client{Transport: &http.Transport{DisableCompression: true}}

func TestCompress(t *testing.T) {
	large, small := strings.Repeat(`{"text":"hello"},`, 200), strings.Repeat("x", compressThreshold-1)
	upstream := bytes.NewBufferString("already encoded " + large).String()
	type headers map[string]string
	for _, tc := range []struct {
		name, method, path, accept string
		status                     int
		header                     headers
		body                       string
		declare                    bool // the length
		gzip, vary                 bool
	}{
		{"json", "GET", "/", "gzip", 200, headers{"Content-Type": "application/json; charset=utf-8"}, large, true, true, true},
		{"json of unknown length", "GET", "/", "gzip", 200, headers{"Content-Type": "application/json"}, large, false, true, true},
		{"error", "POST", "/", "gzip", 400, headers{"Content-Type": "application/json"}, large, true, true, true},
		{"car", "GET", "/", "gzip, deflate, br", 200, headers{"Content-Type": "application/vnd.ipld.car"}, large, true, true, true},
		{"not asked", "GET", "/", "", 200, headers{"Content-Type": "application/json"}, large, true, false, true},
		{"refused", "GET", "/", "gzip;q=0, *", 200, headers{"Content-Type": "application/json"}, large, true, false, true},
		{"small", "GET", "/", "gzip", 200, headers{"Content-Type": "application/json"}, small, true, false, true},
		{"small, of unknown length", "GET", "/", "gzip", 200, headers{"Content-Type": "application/json"}, small, false, false, true},
		{"empty", "POST", "/", "gzip", 200, headers{"Content-Type": "application/json"}, "", false, false, true},
		{"head", "HEAD", "/", "gzip", 200, headers{"Content-Type": "application/json"}, large, true, false, true},
		{"blob", "GET", "/", "gzip", 200, headers{"Content-Type": "application/octet-stream"}, large, true, false, false},
		{"image", "GET", "/", "gzip", 200, headers{"Content-Type": "image/jpeg"}, large, true, false, false},
		{"no type", "GET", "/", "gzip", 200, headers{"Content-Type": ""}, large, true, false, false},
		{"encoded upstream", "GET", "/", "gzip", 200, headers{"Content-Type": "application/json", "Content-Encoding": "br"}, upstream, true, false, true},
		{"part", "GET", "/", "gzip", 206, headers{"Content-Type": "text/css", "Content-Range": "bytes 0-9/99"}, large, true, false, true},
		{"no-transform", "GET", "/", "gzip", 200, headers{"Content-Type": "application/json", "Cache-Control": "private, no-transform"}, large, true, false, false},
		{"not modified", "GET", "/", "gzip", 304, headers{"Content-Type": "application/json"}, "", false, false, true},
		{"account page", "GET", "/account/home", "gzip", 200, headers{"Content-Type": "text/html"}, large, true, false, false},
		{"OAuth client's request", "POST", "/oauth/token", "gzip", 200, headers{"Content-Type": "application/json"}, large, true, true, true},
		{"consent page", "GET", "/oauth/authorize", "gzip", 200, headers{"Content-Type": "text/html"}, large, true, false, false},
	} {
		url := compressTestServer(t, func(e echo.Context) error {
			for k, v := range tc.header {
				e.Response().Header().Set(k, v)
			}
			if tc.declare {
				e.Response().Header().Set("Content-Length", strconv.Itoa(len(tc.body)))
			}
			e.Response().WriteHeader(tc.status)
			for body := tc.body; body != ""; { // in pieces
				n := min(len(body), 700)
				if _, err := io.WriteString(e.Response(), body[:n]); err != nil {
					return err
				}
				body = body[n:]
			}
			return nil
		})
		req, _ := http.NewRequest(tc.method, url+tc.path, nil)
		if tc.accept != "" {
			req.Header.Set("Accept-Encoding", tc.accept)
		}
		resp, err := rawClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		body := string(raw)
		if tc.gzip {
			z, err := gzip.NewReader(bytes.NewReader(raw))
			if err != nil {
				t.Errorf("%s: %v", tc.name, err)
				continue
			}
			b, err := io.ReadAll(z)
			if err != nil {
				t.Errorf("%s: %v", tc.name, err)
			}
			body = string(b)
		}
		want := tc.body
		if tc.method == "HEAD" {
			want = ""
			if resp.ContentLength != int64(len(tc.body)) {
				t.Errorf("%s: length %d, want %d", tc.name, resp.ContentLength, len(tc.body))
			}
		}
		encoding := tc.header["Content-Encoding"]
		if tc.gzip {
			encoding = "gzip"
		}
		vary := ""
		if tc.vary {
			vary = "Accept-Encoding"
		}
		if resp.StatusCode != tc.status || body != want || resp.Header.Get("Content-Encoding") != encoding || resp.Header.Get("Vary") != vary {
			t.Errorf("%s: %d, %d bytes, %v", tc.name, resp.StatusCode, len(body), resp.Header)
		}
	}
}

// TestErrorsVaryToo checks, in the server as New builds it, that an answer
// echo gives for an error is treated as one a handler gives.
func TestErrorsVaryToo(t *testing.T) {
	s := newServerFromArgs(t, "test")
	s.echo.GET("/failing", func(echo.Context) error { return errors.New("no") })
	for path, status := range map[string]int{"/xrpc/com.atproto.server.describeServer": 200, "/nothing/here": 404, "/failing": 500} {
		w := httptest.NewRecorder()
		s.echo.ServeHTTP(w, httptest.NewRequest("GET", path, nil))
		if w.Code != status || w.Header().Get("Vary") != "Accept-Encoding" || !json.Valid(w.Body.Bytes()) {
			t.Errorf("%s: %d %v %s", path, w.Code, w.Header(), w.Body)
		}
	}
}

// TestCompressedFailureShows checks that a response cut short by a failure
// can't be taken for a whole one, now that its length isn't known.
func TestCompressedFailureShows(t *testing.T) {
	for name, fail := range map[string]func() error{
		"error":   func() error { return errors.New("the database went away") },
		"short":   func() error { return nil }, // of what it declared
		"aborted": func() error { panic(http.ErrAbortHandler) },
		// as sync.getRepo, which can't declare a length
		"stream aborted": func() error { panic(http.ErrAbortHandler) },
	} {
		url := compressTestServer(t, func(e echo.Context) error {
			e.Response().Header().Set("Content-Type", "application/vnd.ipld.car")
			if name != "stream aborted" {
				e.Response().Header().Set("Content-Length", "100000")
			}
			io.WriteString(e.Response(), strings.Repeat("block", 4000))
			return fail()
		})
		req, _ := http.NewRequest("GET", url, nil)
		req.Header.Set("Accept-Encoding", "gzip")
		resp, err := rawClient.Do(req)
		if err != nil {
			continue // cut before the headers were sent
		}
		z, err := gzip.NewReader(resp.Body)
		if err == nil {
			_, err = io.ReadAll(z)
		}
		resp.Body.Close()
		if !errors.Is(err, io.ErrUnexpectedEOF) && !errors.Is(err, io.EOF) {
			t.Errorf("%s: the client saw %v", name, err)
		}
	}
}

// TestCompressFlush checks that a flushed part arrives while the handler is
// still running.
func TestCompressFlush(t *testing.T) {
	arrived := make(chan bool)
	url := compressTestServer(t, func(e echo.Context) error {
		e.Response().Header().Set("Content-Type", "text/plain")
		io.WriteString(e.Response(), "first\n")
		e.Response().Flush()
		<-arrived
		_, err := io.WriteString(e.Response(), "second\n")
		return err
	})
	req, _ := http.NewRequest("GET", url, nil)
	req.Header.Set("Accept-Encoding", "gzip")
	resp, err := rawClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	z, err := gzip.NewReader(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	lines := bufio.NewReader(z)
	first, err := lines.ReadString('\n')
	close(arrived)
	rest, _ := io.ReadAll(lines)
	if first != "first\n" || err != nil || string(rest) != "second\n" {
		t.Fatalf("%q, %v, then %q", first, err, rest)
	}
}

func TestAcceptsGzip(t *testing.T) {
	for value, want := range map[string]bool{
		"": false, "gzip": true, "GZIP": true, "deflate, gzip;q=1.0, *;q=0.5": true, "br": false, "*": true, "gzip;q=0": false,
		"*;q=0": false, "gzip;q=0, *": false, "identity, gzip;q=0.5": false, "identity;q=0.5, gzip;q=0.5": true, "gzip; q=0.2": true, "xgzip": false,
	} {
		if got := acceptsGzip([]string{value}); got != want {
			t.Errorf("%q: %v", value, got)
		}
	}
}

// listRecordsPage is like a page of 100 posts as listRecords returns it.
func listRecordsPage() []byte {
	words := strings.Fields("the a of to and in is it you that was for on are as with his they at be this have from or one had by word but not what all were we when your can said there use an each which she do how their if will up other about out many then them these so some her would make like him into time has look two more write go see number no way could people my than first water been call who oil its now find long down day did get come made may part")
	const base32 = "abcdefghijklmnopqrstuvwxyz234567"
	r := rand.New(rand.NewPCG(1, 2))
	random := func(n int) string {
		b := make([]byte, n)
		for i := range b {
			b[i] = base32[r.IntN(32)]
		}
		return string(b)
	}
	var records []map[string]any
	for i := range 100 {
		text := ""
		for range 5 + r.IntN(40) {
			text += words[r.IntN(len(words))] + " "
		}
		records = append(records, map[string]any{
			"uri": "at://did:plc:haydostpatwddwxgk2es6ahc/app.bsky.feed.post/" + random(13), "cid": "bafyrei" + random(52),
			"value": map[string]any{"$type": "app.bsky.feed.post", "text": text, "langs": []string{"en"}, "createdAt": fmt.Sprintf("2026-01-02T03:04:%02d.%03dZ", i%60, r.IntN(1000)),
				"reply": map[string]any{"root": map[string]string{"cid": "bafyrei" + random(52), "uri": "at://did:plc:" + random(24) + "/app.bsky.feed.post/" + random(13)}}},
		})
	}
	b, _ := json.Marshal(map[string]any{"cursor": random(13), "records": records})
	return b
}

// BenchmarkCompress measures what the middleware adds to a response, with a
// page of records and with a small answer.
func BenchmarkCompress(b *testing.B) {
	page := listRecordsPage()
	for _, body := range [][]byte{page, page[:300]} {
		e := echo.New()
		h := func(c echo.Context) error {
			c.Response().Header().Set("Content-Length", strconv.Itoa(len(body)))
			return c.Blob(200, "application/json; charset=utf-8", body)
		}
		for name, handler := range map[string]echo.HandlerFunc{"plain": h, "compress": compress(h)} {
			b.Run(fmt.Sprintf("%d/%s", len(body), name), func(b *testing.B) {
				req := httptest.NewRequest("GET", "/xrpc/com.atproto.repo.listRecords", nil)
				req.Header.Set("Accept-Encoding", "gzip")
				w := &discardResponse{h: http.Header{}}
				b.SetBytes(int64(len(body)))
				b.ReportAllocs()
				for b.Loop() {
					clear(w.h)
					w.n = 0
					if err := handler(e.NewContext(req, w)); err != nil {
						b.Fatal(err)
					}
				}
				b.ReportMetric(float64(w.n), "sent-bytes")
			})
		}
	}
}

type discardResponse struct {
	h http.Header
	n int
}

func (d *discardResponse) Header() http.Header         { return d.h }
func (d *discardResponse) WriteHeader(int)             {}
func (d *discardResponse) Write(b []byte) (int, error) { d.n += len(b); return len(b), nil }
