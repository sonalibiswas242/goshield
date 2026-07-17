package proxy

import (
	"fmt"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"time"

	"github.com/sonalibiswas242/goshield/internal/config"
	"github.com/sonalibiswas242/goshield/internal/middleware"
	"github.com/sonalibiswas242/goshield/internal/telemetry"
	"go.uber.org/zap"
)

// Route pairs a path prefix with its reverse-proxy handler.
type Route struct {
	PathPrefix string
	StripPath  bool
	Handler    http.Handler
}

// Router dispatches requests to the correct upstream based on path prefix.
type Router struct {
	routes  []Route
	log     *zap.Logger
	metrics *telemetry.Metrics
	auth    middleware.AuthMiddleware
}

// AuthMiddleware is a function that wraps an http.Handler with auth logic.
type AuthMiddleware = func(http.Handler) http.Handler

// New builds a Router from the given configuration.
func New(cfg *config.Config, log *zap.Logger, metrics *telemetry.Metrics) (*Router, error) {
	authMW := middleware.Auth(cfg.Auth, metrics, log)

	var routes []Route
	for _, rc := range cfg.Routes {
		upstream, err := url.Parse(rc.Upstream)
		if err != nil {
			return nil, fmt.Errorf("route %q: invalid upstream URL %q: %w", rc.PathPrefix, rc.Upstream, err)
		}

		rp := httputil.NewSingleHostReverseProxy(upstream)

		// Customise the director to rewrite Host header and strip path if needed.
		rp.Director = buildDirector(upstream, rc)

		// Error handler: log upstream failures and record metrics.
		rp.ErrorHandler = buildErrorHandler(rc.PathPrefix, log, metrics)

		// Transport with reasonable timeouts.
		rp.Transport = &http.Transport{
			ResponseHeaderTimeout: 20 * time.Second,
			IdleConnTimeout:       90 * time.Second,
			MaxIdleConns:          100,
		}

		// Chain: auth → logger → reverse proxy
		var h http.Handler = rp
		h = middleware.RequestLogger(log, metrics, rc.PathPrefix)(h)
		h = authMW(h)

		routes = append(routes, Route{
			PathPrefix: rc.PathPrefix,
			StripPath:  rc.StripPath,
			Handler:    h,
		})
	}

	return &Router{routes: routes, log: log, metrics: metrics}, nil
}

// ServeHTTP implements http.Handler — it finds the longest matching prefix
// and delegates to the corresponding upstream handler.
func (r *Router) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	matched := r.match(req.URL.Path)
	if matched == nil {
		r.log.Warn("no route matched", zap.String("path", req.URL.Path))
		http.Error(w, "no route matched", http.StatusBadGateway)
		return
	}
	matched.Handler.ServeHTTP(w, req)
}

// match returns the Route with the longest matching PathPrefix, or nil.
func (r *Router) match(path string) *Route {
	var best *Route
	for i := range r.routes {
		rt := &r.routes[i]
		if strings.HasPrefix(path, rt.PathPrefix) {
			if best == nil || len(rt.PathPrefix) > len(best.PathPrefix) {
				best = rt
			}
		}
	}
	return best
}

// HealthHandler returns a simple /healthz liveness endpoint.
func HealthHandler() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		fmt.Fprintln(w, `{"status":"ok"}`)
	}
}

func buildDirector(upstream *url.URL, rc config.RouteConfig) func(*http.Request) {
	return func(req *http.Request) {
		req.URL.Scheme = upstream.Scheme
		req.URL.Host = upstream.Host
		req.Host = upstream.Host

		if rc.StripPath {
			req.URL.Path = strings.TrimPrefix(req.URL.Path, rc.PathPrefix)
			if req.URL.Path == "" {
				req.URL.Path = "/"
			}
		}

		// Forward client IP via X-Forwarded-For
		if clientIP := req.RemoteAddr; clientIP != "" {
			prior := req.Header.Get("X-Forwarded-For")
			if prior != "" {
				clientIP = prior + ", " + clientIP
			}
			req.Header.Set("X-Forwarded-For", clientIP)
		}
		req.Header.Set("X-Forwarded-Proto", "https")
	}
}

func buildErrorHandler(route string, log *zap.Logger, metrics *telemetry.Metrics) func(http.ResponseWriter, *http.Request, error) {
	return func(w http.ResponseWriter, r *http.Request, err error) {
		metrics.UpstreamErrors.WithLabelValues(route).Inc()
		log.Error("upstream error",
			zap.String("route", route),
			zap.String("path", r.URL.Path),
			zap.Error(err),
		)
		http.Error(w, "bad gateway: upstream unavailable", http.StatusBadGateway)
	}
}
