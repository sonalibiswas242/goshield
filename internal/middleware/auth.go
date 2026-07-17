package middleware

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/sonalibiswas242/goshield/internal/config"
	"github.com/sonalibiswas242/goshield/internal/telemetry"
	"go.uber.org/zap"
)

type contextKey string

const claimsKey contextKey = "jwt_claims"

// Auth returns an HTTP middleware that validates JWT Bearer tokens.
// Requests to paths in cfg.SkipPaths bypass authentication entirely.
func Auth(cfg config.AuthConfig, metrics *telemetry.Metrics, log *zap.Logger) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if !cfg.Enabled {
				next.ServeHTTP(w, r)
				return
			}

			// Check skip-list
			for _, skip := range cfg.SkipPaths {
				if strings.HasPrefix(r.URL.Path, skip) {
					next.ServeHTTP(w, r)
					return
				}
			}

			tokenStr, err := extractBearerToken(r)
			if err != nil {
				metrics.AuthFailures.WithLabelValues("missing_token").Inc()
				log.Warn("auth: missing or malformed bearer token",
					zap.String("path", r.URL.Path),
					zap.String("remote", r.RemoteAddr),
				)
				http.Error(w, "Unauthorized: missing token", http.StatusUnauthorized)
				return
			}

			claims, err := validateJWT(tokenStr, cfg)
			if err != nil {
				metrics.AuthFailures.WithLabelValues("invalid_token").Inc()
				log.Warn("auth: token validation failed",
					zap.String("path", r.URL.Path),
					zap.Error(err),
				)
				http.Error(w, "Unauthorized: "+err.Error(), http.StatusUnauthorized)
				return
			}

			// Inject claims into context for downstream handlers
			ctx := context.WithValue(r.Context(), claimsKey, claims)
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

// ClaimsFromContext retrieves JWT claims injected by the Auth middleware.
func ClaimsFromContext(ctx context.Context) (jwt.MapClaims, bool) {
	c, ok := ctx.Value(claimsKey).(jwt.MapClaims)
	return c, ok
}

func extractBearerToken(r *http.Request) (string, error) {
	h := r.Header.Get("Authorization")
	if h == "" {
		return "", fmt.Errorf("Authorization header absent")
	}
	parts := strings.SplitN(h, " ", 2)
	if len(parts) != 2 || !strings.EqualFold(parts[0], "bearer") {
		return "", fmt.Errorf("Authorization header must be 'Bearer <token>'")
	}
	return parts[1], nil
}

func validateJWT(tokenStr string, cfg config.AuthConfig) (jwt.MapClaims, error) {
	token, err := jwt.Parse(tokenStr, func(t *jwt.Token) (interface{}, error) {
		if _, ok := t.Method.(*jwt.SigningMethodHMAC); !ok {
			return nil, fmt.Errorf("unexpected signing method: %v", t.Header["alg"])
		}
		return []byte(cfg.JWTSecret), nil
	},
		jwt.WithIssuer(cfg.Issuer),
		jwt.WithAudiences(cfg.Audience),
		jwt.WithExpirationRequired(),
		jwt.WithIssuedAt(),
	)
	if err != nil {
		return nil, err
	}

	claims, ok := token.Claims.(jwt.MapClaims)
	if !ok || !token.Valid {
		return nil, fmt.Errorf("invalid token claims")
	}

	// Extra: reject tokens expiring in the past
	if exp, err := claims.GetExpirationTime(); err == nil {
		if exp.Before(time.Now()) {
			return nil, fmt.Errorf("token has expired")
		}
	}

	return claims, nil
}
