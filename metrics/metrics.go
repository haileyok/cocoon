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

	BlobVerifyCarriedOverMissing = promauto.NewCounter(prometheus.CounterOpts{
		Namespace: NAMESPACE,
		Name:      "blob_verify_carried_over_missing_total",
		Help:      "blobs a committed record carries over from its previous version although the account stores no such blob, counted once per committed record and blob",
	})
	// OauthReplayUnrecorded counts credentials accepted without their jti
	// being recorded because a fail-open replay pool was full, by kind
	// ("par_dpop", "par_assertion").
	OauthReplayUnrecorded = promauto.NewCounterVec(prometheus.CounterOpts{
		Namespace: NAMESPACE,
		Name:      "oauth_replay_unrecorded",
		Help:      "credentials accepted without recording their jti because the replay pool was full",
	}, []string{"kind"})
	// UnixSocketNoClientIP counts requests on a Unix socket listener that
	// have no client IP and so share one key in every per-IP rate limit, by
	// reason: "header_absent" (no X-Forwarded-For, as from a health check
	// that connects to the socket itself) or "header_unusable" (the entry
	// where the client should be isn't an IP address, which points at the
	// proxy setup).
	UnixSocketNoClientIP = promauto.NewCounterVec(prometheus.CounterOpts{
		Namespace: NAMESPACE,
		Name:      "unix_socket_no_client_ip_total",
		Help:      "requests on a unix socket listener with no client IP, by reason",
	}, []string{"reason"})
)

// Backups to S3. Without labels, but vectors all the same: a server that isn't
// supposed to make backups has no such series, so an alert on an old backup
// doesn't go off there.
var (
	BackupLastSuccess = promauto.NewGaugeVec(prometheus.GaugeOpts{
		Namespace: NAMESPACE,
		Name:      "backup_last_success_timestamp_seconds",
		Help:      "when the last backup to S3 was completed, 0 if there is none",
	}, nil)

	BackupFailures = promauto.NewCounterVec(prometheus.CounterOpts{
		Namespace: NAMESPACE,
		Name:      "backup_failures_total",
		Help:      "backups to S3 that failed, not counting those that a shutdown cancelled",
	}, nil)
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
		Help:      "com.atproto.sync.requestCrawl calls to each configured relay, by result",
	}, []string{"relay", "result"})

	RelayRequestCrawlTriggers = promauto.NewCounterVec(prometheus.CounterOpts{
		Namespace: NAMESPACE,
		Name:      "relay_request_crawl_triggers_total",
		Help:      "times a requestCrawl round was triggered, by trigger and whether it ran or was throttled",
	}, []string{"trigger", "outcome"})
)

// OauthRefreshScopeFallbacks counts OAuth refreshes that re-issued the
// session's previous scope because its consented scope could not be
// resolved again (an include: set or space type that is gone or unreachable).
var OauthRefreshScopeFallbacks = promauto.NewCounter(prometheus.CounterOpts{
	Namespace: NAMESPACE,
	Name:      "oauth_refresh_scope_fallbacks_total",
	Help:      "OAuth refreshes that re-issued the previous scope because re-resolution failed",
})
