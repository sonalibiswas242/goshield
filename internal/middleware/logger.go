package middleware

import (
	"net/http"
	"time"

	"github.com/sonalibiswas242/goshield/internal/telemetry"
	"go.uber.org/zap"
)

// responseWriter wraps http.ResponseWriter to capture the status code.
type responseWriter struct {
	http.ResponseWriter
	statusCode int
	written    int64
}

func newResponseWriter(w http.ResponseWriter) *responseWriter {
	return &responseWriter{ResponseWriter: w, statusCode: http.StatusOK}
}

func (rw *responseWriter) WriteHeader(code int) {
	rw.statusCode = code
	rw.ResponseWriter.WriteHeader(code)
}

func (rw *responseWriter) Write(b []byte) (int, error) {
	n, err := rw.ResponseWriter.Write(b)
	rw.written += int64(n)
	return n, err
}

// RequestLogger returns a middleware that logs every request with
// method, path, status, latency, and bytes written.
func RequestLogger(log *zap.Logger, metrics *telemetry.Metrics, route string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			start := time.Now()
			rw := newResponseWriter(w)

			metrics.ActiveConns.Inc()
			defer metrics.ActiveConns.Dec()

			next.ServeHTTP(rw, r)

			duration := time.Since(start)
			statusStr := http.StatusText(rw.statusCode)

			log.Info("request",
				zap.String("request_id", IDFromContext(r.Context())),
				zap.String("method", r.Method),
				zap.String("path", r.URL.Path),
				zap.String("query", r.URL.RawQuery),
				zap.String("remote", r.RemoteAddr),
				zap.String("user_agent", r.UserAgent()),
				zap.Int("status", rw.statusCode),
				zap.String("status_text", statusStr),
				zap.Duration("latency", duration),
				zap.Int64("bytes_written", rw.written),
				zap.String("route", route),
			)

			metrics.RequestsTotal.WithLabelValues(route, r.Method, http.StatusText(rw.statusCode)).Inc()
			metrics.RequestDuration.WithLabelValues(route, r.Method).Observe(duration.Seconds())
		})
	}
}
