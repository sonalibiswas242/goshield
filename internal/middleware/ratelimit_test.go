package middleware_test

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/sonalibiswas242/goshield/internal/middleware"
	"go.uber.org/zap"
)

func rateLimitMW(rps float64, burst int) func(http.Handler) http.Handler {
	return middleware.RateLimit(middleware.RateLimitConfig{
		RequestsPerSecond: rps,
		Burst:             burst,
		Enabled:           true,
	}, zap.NewNop())
}

func TestRateLimit_AllowsUpToBurst(t *testing.T) {
	burst := 5
	mw := rateLimitMW(1, burst)

	handler := mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	for i := 0; i < burst; i++ {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.RemoteAddr = "10.0.0.1:1234"
		rr := httptest.NewRecorder()
		handler.ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Errorf("request %d: expected 200 got %d", i+1, rr.Code)
		}
	}
}

func TestRateLimit_BlocksAfterBurst(t *testing.T) {
	burst := 3
	mw := rateLimitMW(0.001, burst)

	handler := mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	for i := 0; i < burst; i++ {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.RemoteAddr = "10.0.0.2:1234"
		handler.ServeHTTP(httptest.NewRecorder(), req)
	}

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.RemoteAddr = "10.0.0.2:1234"
	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)

	if rr.Code != http.StatusTooManyRequests {
		t.Errorf("expected 429 after burst exhausted, got %d", rr.Code)
	}
	if rr.Header().Get("Retry-After") == "" {
		t.Error("expected Retry-After header on 429 response")
	}
}

func TestRateLimit_IndependentPerIP(t *testing.T) {
	burst := 2
	mw := rateLimitMW(0.001, burst)

	handler := mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	for i := 0; i < burst+1; i++ {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.RemoteAddr = "10.0.0.3:1234"
		handler.ServeHTTP(httptest.NewRecorder(), req)
	}

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.RemoteAddr = "10.0.0.4:1234"
	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Errorf("IP B should not be throttled by IP A exhausted bucket, got %d", rr.Code)
	}
}

func TestRateLimit_Disabled_AlwaysAllows(t *testing.T) {
	mw := middleware.RateLimit(middleware.RateLimitConfig{Enabled: false}, zap.NewNop())
	called := false
	handler := mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
	}))
	for i := 0; i < 100; i++ {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		handler.ServeHTTP(httptest.NewRecorder(), req)
	}
	if !called {
		t.Error("disabled rate limiter must always call next handler")
	}
}
