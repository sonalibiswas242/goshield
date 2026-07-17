package telemetry

import (
	"net/http"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

// Metrics holds all Prometheus counters and histograms for GoShield.
type Metrics struct {
	RequestsTotal    *prometheus.CounterVec
	RequestDuration  *prometheus.HistogramVec
	ActiveConns      prometheus.Gauge
	UpstreamErrors   *prometheus.CounterVec
	AuthFailures     *prometheus.CounterVec
}

// NewMetrics registers and returns all GoShield metrics.
func NewMetrics() *Metrics {
	return &Metrics{
		RequestsTotal: promauto.NewCounterVec(prometheus.CounterOpts{
			Name: "goshield_requests_total",
			Help: "Total number of proxied requests, labelled by route and status code.",
		}, []string{"route", "method", "status"}),

		RequestDuration: promauto.NewHistogramVec(prometheus.HistogramOpts{
			Name:    "goshield_request_duration_seconds",
			Help:    "End-to-end request latency in seconds.",
			Buckets: prometheus.DefBuckets,
		}, []string{"route", "method"}),

		ActiveConns: promauto.NewGauge(prometheus.GaugeOpts{
			Name: "goshield_active_connections",
			Help: "Number of connections currently being proxied.",
		}),

		UpstreamErrors: promauto.NewCounterVec(prometheus.CounterOpts{
			Name: "goshield_upstream_errors_total",
			Help: "Total number of upstream connection errors.",
		}, []string{"route"}),

		AuthFailures: promauto.NewCounterVec(prometheus.CounterOpts{
			Name: "goshield_auth_failures_total",
			Help: "Total number of authentication failures.",
		}, []string{"reason"}),
	}
}

// Handler returns an HTTP handler exposing Prometheus metrics.
func MetricsHandler() http.Handler {
	return promhttp.Handler()
}
