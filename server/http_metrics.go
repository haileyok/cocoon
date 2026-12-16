package server

import (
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

func httpMetricsMethod(m string) string {
	if _, ok := httpMetricsMethods[m]; ok {
		return m
	}
	return otherLabel
}
