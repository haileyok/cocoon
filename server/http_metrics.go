package server

import (
	"errors"
	"net"
	"net/http"
	"strings"

	"github.com/labstack/echo-contrib/echoprometheus"
	"github.com/labstack/echo/v4"
	"github.com/prometheus/client_golang/prometheus"
)

// otherLabel is the label value for any request host or method that is not in
// the bounded set below.
const otherLabel = "other"

// httpMetricsMethods are the request methods that keep their own method label.
var httpMetricsMethods = map[string]struct{}{
	http.MethodGet: {}, http.MethodHead: {}, http.MethodPost: {}, http.MethodPut: {},
	http.MethodPatch: {}, http.MethodDelete: {}, http.MethodOptions: {},
}

// newHTTPMetricsMiddleware is echoprometheus's request middleware with every
// label bounded. By default it labels each request with the raw Host header,
// the raw method and, for a request no route matches, the raw URL path. All
// three are chosen by the client, and every distinct value creates series
// (two of them histograms) that are never deleted, so anyone could grow
// memory and /metrics without limit with unauthenticated requests.
//
// The code label is bounded too: the service proxy passes on whatever status
// the upstream sent, and the client picks the upstream with atproto-proxy, so
// it could otherwise mint about 900 codes. See httpMetricsStatus.
//
// The metric names are unchanged (cocoon_requests_total and so on). reg is
// where they are registered; nil means prometheus.DefaultRegisterer.
func newHTTPMetricsMiddleware(hostname string, reg prometheus.Registerer) echo.MiddlewareFunc {
	hostname = strings.ToLower(hostname)
	return echoprometheus.NewMiddlewareWithConfig(echoprometheus.MiddlewareConfig{
		Subsystem:  "cocoon",
		Registerer: reg,
		// Requests that match no route share the url label "" instead of
		// each getting their own path.
		DoNotUseRequestPathFor404: true,
		StatusCodeResolver:        httpMetricsStatusResolver,
		LabelFuncs: map[string]echoprometheus.LabelValueFunc{
			"host": func(c echo.Context, _ error) string {
				return httpMetricsHost(hostname, c.Request().Host)
			},
			"method": func(c echo.Context, _ error) string {
				return httpMetricsMethod(c.Request().Method)
			},
		},
	})
}

// httpMetricsHost returns the configured hostname when the request was made to
// it (with or without a port), and otherLabel for every other Host header.
func httpMetricsHost(hostname, host string) string {
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	if hostname != "" && strings.EqualFold(host, hostname) {
		return hostname
	}
	return otherLabel
}

// httpMetricsStatusResolver is echoprometheus's default status resolver,
// followed by httpMetricsStatus.
func httpMetricsStatusResolver(c echo.Context, err error) int {
	status := c.Response().Status
	if err != nil {
		var httpError *echo.HTTPError
		if errors.As(err, &httpError) {
			status = httpError.Code
		}
		if status == 0 || status == http.StatusOK {
			status = http.StatusInternalServerError
		}
	}
	return httpMetricsStatus(status)
}

// httpMetricsStatus keeps every status code Go knows a name for and collapses
// any other to its class: 777 becomes 700, 599 becomes 500. That allows at
// most ten unnamed values.
func httpMetricsStatus(code int) int {
	if http.StatusText(code) != "" {
		return code
	}
	if code < 0 || code > 999 {
		return 0
	}
	return code / 100 * 100
}

func httpMetricsMethod(m string) string {
	if _, ok := httpMetricsMethods[m]; ok {
		return m
	}
	return otherLabel
}
