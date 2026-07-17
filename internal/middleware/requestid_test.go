package middleware_test

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/sonalibiswas242/goshield/internal/middleware"
)

func TestRequestID_GeneratesIDWhenAbsent(t *testing.T) {
	var capturedID string

	handler := middleware.RequestID(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		capturedID = middleware.IDFromContext(r.Context())
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)

	if capturedID == "" {
		t.Error("expected a request ID in context, got empty string")
	}
	if len(capturedID) != 32 {
		t.Errorf("expected 32-char hex ID, got %q (len %d)", capturedID, len(capturedID))
	}
	if rr.Header().Get(middleware.HeaderRequestID) != capturedID {
		t.Error("response header X-Request-ID should match context ID")
	}
}

func TestRequestID_ReusesClientID(t *testing.T) {
	const clientID = "abc123def456abc123def456abc12345"

	var capturedID string
	handler := middleware.RequestID(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		capturedID = middleware.IDFromContext(r.Context())
		// Also verify forwarding header was set
		if r.Header.Get(middleware.HeaderCorrelationID) != clientID {
			t.Errorf("upstream correlation header mismatch: got %q", r.Header.Get(middleware.HeaderCorrelationID))
		}
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set(middleware.HeaderRequestID, clientID)
	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)

	if capturedID != clientID {
		t.Errorf("expected context ID %q, got %q", clientID, capturedID)
	}
}

func TestRequestID_UniquePerRequest(t *testing.T) {
	ids := map[string]struct{}{}

	handler := middleware.RequestID(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ids[middleware.IDFromContext(r.Context())] = struct{}{}
		w.WriteHeader(http.StatusOK)
	}))

	for i := 0; i < 100; i++ {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		rr := httptest.NewRecorder()
		handler.ServeHTTP(rr, req)
	}

	if len(ids) != 100 {
		t.Errorf("expected 100 unique IDs, got %d (collision detected)", len(ids))
	}
}
