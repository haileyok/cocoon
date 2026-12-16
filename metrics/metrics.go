package metrics

import (
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
)

const (
	NAMESPACE = "cocoon"
)

var (
	// The subscribeRepos metrics carry no per-connection label. Anyone can
	// open a subscribeRepos stream, and each label value would be a series
	// that is never deleted; the connecting address and User-Agent belong in
	// the connection's logs only.
	RelaysConnected = promauto.NewGauge(prometheus.GaugeOpts{
		Namespace: NAMESPACE,
		Name:      "relays_connected",
		Help:      "number of open subscribeRepos connections",
	})

	RelaySends = promauto.NewCounterVec(prometheus.CounterOpts{
		Namespace: NAMESPACE,
		Name:      "relay_sends",
		Help:      "number of frames sent to subscribeRepos connections, by kind",
	}, []string{"kind"})

	RepoOperations = promauto.NewCounterVec(prometheus.CounterOpts{
		Namespace: NAMESPACE,
		Name:      "repo_operations",
		Help:      "number of operations made against repos",
	}, []string{"kind"})
)

// Outbound HTTP requests, made by cocoon to other services. Every attempt is
// counted, including each retry and each redirect hop. See internal/outbound
// for the label values.
var (
	OutboundRequests = promauto.NewCounterVec(prometheus.CounterOpts{
		Namespace: NAMESPACE,
		Name:      "outbound_requests_total",
		Help:      "outbound HTTP request attempts, by service, host, method and result",
	}, []string{"service", "host", "method", "result"})

	OutboundRequestDuration = promauto.NewHistogramVec(prometheus.HistogramOpts{
		Namespace: NAMESPACE,
		Name:      "outbound_request_duration_seconds",
		Help:      "time from sending an outbound HTTP request attempt to receiving its response headers or error",
		Buckets:   []float64{0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 20, 30, 60, 120},
	}, []string{"service", "host", "result"})

	RelayRequestCrawls = promauto.NewCounterVec(prometheus.CounterOpts{
		Namespace: NAMESPACE,
		Name:      "relay_request_crawl_total",
		Help:      "com.atproto.sync.requestCrawl calls to each configured relay, by final result after retries",
	}, []string{"relay", "result"})

	RelayRequestCrawlTriggers = promauto.NewCounterVec(prometheus.CounterOpts{
		Namespace: NAMESPACE,
		Name:      "relay_request_crawl_triggers_total",
		Help:      "times a requestCrawl round was triggered, by trigger and whether it ran or was throttled",
	}, []string{"trigger", "outcome"})
)
