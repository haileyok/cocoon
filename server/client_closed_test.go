package server

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/haileyok/cocoon/internal/helpers"
	"github.com/labstack/echo/v4"
)

// TestClientClosedRequest checks that a handler failing after its client went
// away answers 499, whether it wrote helpers.ServerError or returned an error,
// and that the same failures with the client still there stay 500.
func TestClientClosedRequest(t *testing.T) {
	e := echo.New()
	e.Use(compress)
	e.Use(clientClosedRequest)
	e.GET("/written", func(c echo.Context) error { return helpers.ServerError(c, nil) })
	e.GET("/returned", func(c echo.Context) error { return errors.New("context canceled") })

	for _, path := range []string{"/written", "/returned"} {
		for _, gone := range []bool{false, true} {
			ctx, cancel := context.WithCancel(context.Background())
			if gone {
				cancel()
			}
			req := httptest.NewRequest(http.MethodGet, path, nil).WithContext(ctx)
			rec := httptest.NewRecorder()
			e.ServeHTTP(rec, req)
			cancel()
			want := http.StatusInternalServerError
			if gone {
				want = helpers.StatusClientClosedRequest
			}
			if rec.Code != want {
				t.Errorf("%s, client gone %v: status %d, want %d", path, gone, rec.Code, want)
			}
		}
	}
}
