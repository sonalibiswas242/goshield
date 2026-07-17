package middleware_test

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/sonalibiswas242/goshield/internal/middleware"
	"go.uber.org/zap"
)

func TestRequestID_GeneratesIDWhenAbsent(t *testing.T) {
	mw := middleware.RequestID(zap.NewNop())

	var capturedID string
	handler := mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// The middleware must inject the ID into context.
		capturedID = middleware.RequestIDFromContext(r.Context())
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest(http.MethodGet, "/api/test", nil)
	// No X-Request-ID header set.
	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)

	if capturedID == "" {
		t.Error("expected a generated request ID in context, got empty string")
	}
	if rr.Header().Get(middleware.RequestIDHeader) == "" {
		t.Error("expected X-Request-ID to be set on response header")
	}
	if req.Header.Get(middleware.RequestIDHeader) == "" {
		t.Error("expected X-Request-ID to be forwarded to upstream (request header)")
	}
}

func TestRequestID_HonoursExistingID(t *testing.T) {
	mw := middleware.RequestID(zap.NewNop())
	existingID := "my-gateway-set-this-id-abc123"

	var capturedID string
	handler := mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		capturedID = middleware.RequestIDFromContext(r.Context())
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest(http.MethodGet, "/api/test", nil)
	req.Header.Set(middleware.RequestIDHeader, existingID)
	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)

	if capturedID != existingID {
		t.Errorf("expected existing ID %q to be preserved, got %q", existingID, capturedID)
	}
	if rr.Header().Get(middleware.RequestIDHeader) != existingID {
		t.Errorf("expected response header to carry existing ID %q", existingID)
	}
}

func TestRequestID_UniquePerRequest(t *testing.T) {
	mw := middleware.RequestID(zap.NewNop())

	ids := make([]string, 10)
	for i := range ids {
		handler := mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			ids[i] = middleware.RequestIDFromContext(r.Context())
		}))
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		handler.ServeHTTP(httptest.NewRecorder(), req)
	}

	seen := make(map[string]bool)
	for _, id := range ids {
		if seen[id] {
			t.Errorf("duplicate request ID generated: %q", id)
		}
		seen[id] = true
	}
}
