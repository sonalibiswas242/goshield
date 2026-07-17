package middleware

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"net/http"
)

// requestIDKey is the context key for the request ID.
type requestIDKey struct{}

const (
	// HeaderRequestID is the header name we read from (if present) and always write.
	HeaderRequestID     = "X-Request-ID"
	// HeaderCorrelationID is forwarded to the upstream so it can correlate logs.
	HeaderCorrelationID = "X-Correlation-ID"
)

// RequestID is middleware that:
//  1. Reads X-Request-ID from the incoming request (if the client sent one).
//  2. Generates a new random ID if none was present.
//  3. Stores it in the request context.
//  4. Adds it to the response headers so clients can correlate.
//  5. Forwards it upstream via X-Correlation-ID.
func RequestID(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Re-use a client-supplied ID or generate a fresh one.
		id := r.Header.Get(HeaderRequestID)
		if id == "" {
			id = newID()
		}

		// Store in context so other middleware / handlers can read it.
		ctx := context.WithValue(r.Context(), requestIDKey{}, id)
		r = r.WithContext(ctx)

		// Tell the upstream about this request.
		r.Header.Set(HeaderCorrelationID, id)

		// Echo it back to the client on the response.
		w.Header().Set(HeaderRequestID, id)

		next.ServeHTTP(w, r)
	})
}

// IDFromContext retrieves the request ID stored by RequestID middleware.
// Returns an empty string if none is present.
func IDFromContext(ctx context.Context) string {
	id, _ := ctx.Value(requestIDKey{}).(string)
	return id
}

// newID generates a 16-byte (32 hex character) cryptographically random ID.
func newID() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		// Extremely unlikely; fall back to a fixed string rather than panicking.
		return "00000000000000000000000000000000"
	}
	return hex.EncodeToString(b)
}
