package middleware

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"net/http"

	"go.uber.org/zap"
)

const (
	// RequestIDHeader is the canonical header name for distributed tracing.
	// This is the same header used by AWS ALB, GCP Load Balancer, and Nginx.
	RequestIDHeader = "X-Request-ID"

	requestIDKey contextKey = "request_id"
)

// RequestID is a middleware that:
//  1. Reads X-Request-ID from the incoming request (if a gateway already set it)
//  2. Generates a new cryptographically random ID if none is present
//  3. Injects it into the request context and response headers
//  4. Forwards it to the upstream so the backend can log the same ID
//
// This creates a single traceable ID across: client → GoShield → upstream → logs.
func RequestID(log *zap.Logger) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			// Honour an existing ID from a parent gateway (e.g. an upstream load balancer).
			requestID := r.Header.Get(RequestIDHeader)
			if requestID == "" {
				var err error
				requestID, err = generateID()
				if err != nil {
					// Fallback: use a static marker so we know generation failed.
					requestID = "id-generation-failed"
					log.Error("request ID generation failed", zap.Error(err))
				}
			}

			// Attach to context so downstream handlers (e.g. auth, logger) can read it.
			ctx := context.WithValue(r.Context(), requestIDKey, requestID)

			// Forward to upstream — the backend service can log this same ID.
			r.Header.Set(RequestIDHeader, requestID)

			// Set on the response so the client can correlate with their own logs.
			w.Header().Set(RequestIDHeader, requestID)

			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

// RequestIDFromContext retrieves the request ID injected by the RequestID middleware.
// Returns empty string if not present.
func RequestIDFromContext(ctx context.Context) string {
	id, _ := ctx.Value(requestIDKey).(string)
	return id
}

// generateID returns a 16-byte (128-bit) cryptographically random hex string.
// This is the same size as a UUIDv4 without the hyphens.
func generateID() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}
