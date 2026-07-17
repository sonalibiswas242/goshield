package middleware_test

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/sonalibiswas242/goshield/internal/config"
	"github.com/sonalibiswas242/goshield/internal/middleware"
	"github.com/sonalibiswas242/goshield/internal/telemetry"
	"go.uber.org/zap"
)

const testSecret = "test-secret-key-32-bytes-long!!!"

func makeToken(t *testing.T, secret, issuer, audience string, exp time.Time) string {
	t.Helper()
	claims := jwt.MapClaims{
		"iss": issuer,
		"aud": jwt.ClaimStrings{audience},
		"exp": exp.Unix(),
		"iat": time.Now().Unix(),
		"sub": "user-123",
	}
	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	signed, err := token.SignedString([]byte(secret))
	if err != nil {
		t.Fatalf("signing token: %v", err)
	}
	return signed
}

func authMiddlewareFor(enabled bool) func(http.Handler) http.Handler {
	cfg := config.AuthConfig{
		Enabled:   enabled,
		JWTSecret: testSecret,
		Issuer:    "goshield",
		Audience:  "test-audience",
		SkipPaths: []string{"/public"},
	}
	return middleware.Auth(cfg, telemetry.NewMetrics(), zap.NewNop())
}

func TestAuth_ValidToken_Passes(t *testing.T) {
	mw := authMiddlewareFor(true)
	token := makeToken(t, testSecret, "goshield", "test-audience", time.Now().Add(time.Hour))

	called := false
	handler := mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest(http.MethodGet, "/api/data", nil)
	req.Header.Set("Authorization", fmt.Sprintf("Bearer %s", token))
	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)

	if !called {
		t.Error("expected next handler to be called")
	}
	if rr.Code != http.StatusOK {
		t.Errorf("expected 200 got %d", rr.Code)
	}
}

func TestAuth_MissingToken_Returns401(t *testing.T) {
	mw := authMiddlewareFor(true)

	handler := mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("next handler must not be called")
	}))

	req := httptest.NewRequest(http.MethodGet, "/api/data", nil)
	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)

	if rr.Code != http.StatusUnauthorized {
		t.Errorf("expected 401 got %d", rr.Code)
	}
}

func TestAuth_ExpiredToken_Returns401(t *testing.T) {
	mw := authMiddlewareFor(true)
	token := makeToken(t, testSecret, "goshield", "test-audience", time.Now().Add(-time.Hour))

	handler := mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("next handler must not be called for expired token")
	}))

	req := httptest.NewRequest(http.MethodGet, "/api/data", nil)
	req.Header.Set("Authorization", fmt.Sprintf("Bearer %s", token))
	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)

	if rr.Code != http.StatusUnauthorized {
		t.Errorf("expected 401 got %d", rr.Code)
	}
}

func TestAuth_SkipPath_Bypasses(t *testing.T) {
	mw := authMiddlewareFor(true)

	called := false
	handler := mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest(http.MethodGet, "/public/page", nil)
	// No Authorization header
	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)

	if !called {
		t.Error("skip-path should bypass auth and call next handler")
	}
}

func TestAuth_Disabled_AllowsAll(t *testing.T) {
	mw := authMiddlewareFor(false)

	called := false
	handler := mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
	}))

	req := httptest.NewRequest(http.MethodGet, "/anything", nil)
	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)

	if !called {
		t.Error("disabled auth should always call next handler")
	}
}
