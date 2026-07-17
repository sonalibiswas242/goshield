package proxy_test

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/sonalibiswas242/goshield/internal/config"
	"github.com/sonalibiswas242/goshield/internal/proxy"
	"github.com/sonalibiswas242/goshield/internal/telemetry"
	"go.uber.org/zap"
)

func newTestRouter(t *testing.T, routes []config.RouteConfig) *proxy.Router {
	t.Helper()

	// Spin up a dummy backend
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(`{"backend":"ok"}`)) //nolint:errcheck
	}))
	t.Cleanup(backend.Close)

	// Point all routes at the dummy backend
	for i := range routes {
		routes[i].Upstream = backend.URL
	}

	cfg := &config.Config{
		Server: config.ServerConfig{HTTPAddr: ":0"},
		Routes: routes,
		Auth:   config.AuthConfig{Enabled: false},
	}

	log := zap.NewNop()
	metrics := telemetry.NewMetrics()

	r, err := proxy.New(cfg, log, metrics)
	if err != nil {
		t.Fatalf("proxy.New: %v", err)
	}
	return r
}

func TestRouter_ExactPrefixMatch(t *testing.T) {
	router := newTestRouter(t, []config.RouteConfig{
		{PathPrefix: "/api", Upstream: "placeholder"},
	})

	req := httptest.NewRequest(http.MethodGet, "/api/users", nil)
	rr := httptest.NewRecorder()
	router.ServeHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Errorf("expected 200 got %d", rr.Code)
	}
}

func TestRouter_NoRouteReturns502(t *testing.T) {
	router := newTestRouter(t, []config.RouteConfig{
		{PathPrefix: "/api", Upstream: "placeholder"},
	})

	req := httptest.NewRequest(http.MethodGet, "/unknown", nil)
	rr := httptest.NewRecorder()
	router.ServeHTTP(rr, req)

	if rr.Code != http.StatusBadGateway {
		t.Errorf("expected 502 got %d", rr.Code)
	}
}

func TestRouter_LongestPrefixWins(t *testing.T) {
	// We need two separate backends to tell them apart
	hit := make(chan string, 1)

	backendA := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hit <- "A"
		w.WriteHeader(http.StatusOK)
	}))
	defer backendA.Close()

	backendB := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hit <- "B"
		w.WriteHeader(http.StatusOK)
	}))
	defer backendB.Close()

	cfg := &config.Config{
		Server: config.ServerConfig{HTTPAddr: ":0"},
		Routes: []config.RouteConfig{
			{PathPrefix: "/api", Upstream: backendA.URL},
			{PathPrefix: "/api/v2", Upstream: backendB.URL},
		},
		Auth: config.AuthConfig{Enabled: false},
	}

	router, err := proxy.New(cfg, zap.NewNop(), telemetry.NewMetrics())
	if err != nil {
		t.Fatal(err)
	}

	req := httptest.NewRequest(http.MethodGet, "/api/v2/resource", nil)
	rr := httptest.NewRecorder()
	router.ServeHTTP(rr, req)

	select {
	case which := <-hit:
		if which != "B" {
			t.Errorf("longest prefix should route to B, got %s", which)
		}
	default:
		t.Error("no backend was hit")
	}
}

func TestHealthHandler(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	rr := httptest.NewRecorder()
	proxy.HealthHandler()(rr, req)

	if rr.Code != http.StatusOK {
		t.Errorf("expected 200 got %d", rr.Code)
	}
	body := rr.Body.String()
	if body == "" {
		t.Error("health handler returned empty body")
	}
}
