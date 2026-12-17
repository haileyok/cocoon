package xrpc

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-playground/validator"
	"github.com/haileyok/cocoon/internal/lexicon"
	"github.com/labstack/echo/v4"
)

// The benchmarks compare this package with what handlers used before it:
// echo's reflecting binder and the struct validator, neither of which checked
// as much.

const benchQuery = "repo=did:plc:z72i7hdynmk6r22z27h6tvur&collection=app.bsky.feed.post&limit=100&cursor=3jzfcijpj2z2a&reverse=true"

func BenchmarkParams(b *testing.B) {
	b.Run("lexicon", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			p, err := lexicon.MethodFor("com.atproto.repo.listRecords").ParseParams(benchQuery)
			if err != nil || p.Int("limit") != 100 || p.String("repo") == "" || p.String("collection") == "" || p.String("cursor") == "" || !p.Bool("reverse") {
				b.Fatal(err)
			}
		}
	})
	b.Run("echo", func(b *testing.B) {
		r := httptest.NewRequest("GET", "/xrpc/com.atproto.repo.listRecords?"+benchQuery, nil)
		e := echo.New()
		v := validator.New()
		b.ReportAllocs()
		for b.Loop() {
			c := e.NewContext(r, nil)
			var in struct {
				Repo       string `query:"repo" validate:"required"`
				Collection string `query:"collection" validate:"required"`
				Limit      int64  `query:"limit"`
				Cursor     string `query:"cursor"`
				Reverse    bool   `query:"reverse"`
			}
			if err := (&echo.DefaultBinder{}).BindQueryParams(c, &in); err != nil || v.Struct(in) != nil || in.Limit != 100 {
				b.Fatal(err)
			}
		}
	})
}

func BenchmarkBody(b *testing.B) {
	small := `{"identifier":"alice.test","password":"correct horse battery staple"}`
	post := `{"repo":"did:plc:z72i7hdynmk6r22z27h6tvur","collection":"app.bsky.feed.post","record":{"$type":"app.bsky.feed.post","text":"` + strings.Repeat("hello ", 40) +
		`","createdAt":"2026-01-01T00:00:00.000Z","langs":["en"],"facets":[{"index":{"byteStart":0,"byteEnd":5},"features":[{"$type":"app.bsky.richtext.facet#link","uri":"https://example.com"}]}]}}`
	type session struct {
		Identifier string `json:"identifier" validate:"required"`
		Password   string `json:"password" validate:"required"`
	}
	type create struct {
		Repo       string         `json:"repo" validate:"required"`
		Collection string         `json:"collection" validate:"required"`
		Record     map[string]any `json:"record" validate:"required"`
	}
	type createRaw struct {
		Repo       string `json:"repo"`
		Collection string `json:"collection"`
		Record     []byte `json:"-"`
	}
	for _, tc := range []struct {
		name, nsid, body string
		dst, echoDst     func() any
	}{
		{"createSession", "com.atproto.server.createSession", small, func() any { return new(session) }, func() any { return new(session) }},
		{"createRecord", "com.atproto.repo.createRecord", post, func() any { return new(createRaw) }, func() any { return new(create) }},
	} {
		e := echo.New()
		request := func() echo.Context {
			r := httptest.NewRequest("POST", "/xrpc/"+tc.nsid, strings.NewReader(tc.body))
			r.Header.Set("Content-Type", "application/json")
			return e.NewContext(r, nil)
		}
		b.Run(tc.name+"/lexicon", func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				if err := Bind(request(), tc.nsid, tc.dst()); err != nil {
					b.Fatal(err)
				}
			}
		})
		v := validator.New()
		b.Run(tc.name+"/echo", func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				dst := tc.echoDst()
				if err := request().Bind(dst); err != nil || v.Struct(dst) != nil {
					b.Fatal(err)
				}
			}
		})
		b.Run(tc.name+"/request-only", func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				request()
			}
		})
	}
}

// BenchmarkJSON compares the serializer with echo's, which sends no ETag and no
// length.
func BenchmarkJSON(b *testing.B) {
	type record struct {
		URI   string         `json:"uri"`
		CID   string         `json:"cid"`
		Value map[string]any `json:"value"`
	}
	page := func(n int) any {
		records := make([]record, n)
		for i := range records {
			records[i] = record{
				URI:   fmt.Sprintf("at://did:plc:z72i7hdynmk6r22z27h6tvur/app.bsky.feed.post/3jzfcijp%05d", i),
				CID:   "bafyreidfayvfuwqa7qlnopdjiqrxzs6blmoeu4rujcjtnci5beludirz2a",
				Value: map[string]any{"$type": "app.bsky.feed.post", "text": strings.Repeat("hello ", 40), "createdAt": "2026-01-01T00:00:00.000Z"},
			}
		}
		return map[string]any{"records": records}
	}
	e := echo.New()
	for _, n := range []int{1, 100} {
		v := page(n)
		for _, tc := range []struct {
			name string
			s    echo.JSONSerializer
		}{{"xrpc", JSONSerializer{}}, {"echo", echo.DefaultJSONSerializer{}}} {
			b.Run(fmt.Sprintf("%d records/%s", n, tc.name), func(b *testing.B) {
				r := httptest.NewRequest("GET", "/xrpc/com.atproto.repo.listRecords", nil)
				w := discard{}
				b.ReportAllocs()
				for b.Loop() {
					clear(w)
					c := e.NewContext(r, w)
					c.Response().Header().Set("Content-Type", echo.MIMEApplicationJSON)
					c.Response().Status = 200
					if err := tc.s.Serialize(c, v, ""); err != nil {
						b.Fatal(err)
					}
				}
			})
		}
	}
}

// discard is a response whose body nobody reads.
type discard http.Header

func (d discard) Header() http.Header         { return http.Header(d) }
func (d discard) WriteHeader(int)             {}
func (d discard) Write(b []byte) (int, error) { return len(b), nil }
