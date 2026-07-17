package middleware

import (
	"net/http"
	"strings"
	"sync"
	"time"

	"go.uber.org/zap"
)

// RateLimitConfig controls the token bucket parameters.
type RateLimitConfig struct {
	// RequestsPerSecond is the steady-state fill rate of the bucket.
	RequestsPerSecond float64
	// Burst is the maximum token capacity — allows short traffic spikes.
	Burst   int
	Enabled bool
}

// bucket is a single token bucket for one client IP.
type bucket struct {
	mu       sync.Mutex
	tokens   float64
	lastSeen time.Time
}

// allow returns true if a token is available, refilling based on elapsed time.
func (b *bucket) allow(rate float64, burst int) bool {
	b.mu.Lock()
	defer b.mu.Unlock()

	now := time.Now()
	elapsed := now.Sub(b.lastSeen).Seconds()
	b.lastSeen = now

	// Refill proportional to time elapsed, capped at burst.
	b.tokens += elapsed * rate
	if b.tokens > float64(burst) {
		b.tokens = float64(burst)
	}

	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

// rateLimiter holds one bucket per client IP.
type rateLimiter struct {
	mu      sync.Mutex
	buckets map[string]*bucket
	cfg     RateLimitConfig
}

func newRateLimiter(cfg RateLimitConfig) *rateLimiter {
	l := &rateLimiter{
		buckets: make(map[string]*bucket),
		cfg:     cfg,
	}
	go l.evictLoop()
	return l
}

func (l *rateLimiter) allow(ip string) bool {
	l.mu.Lock()
	b, ok := l.buckets[ip]
	if !ok {
		b = &bucket{tokens: float64(l.cfg.Burst), lastSeen: time.Now()}
		l.buckets[ip] = b
	}
	l.mu.Unlock()
	return b.allow(l.cfg.RequestsPerSecond, l.cfg.Burst)
}

func (l *rateLimiter) evictLoop() {
	ticker := time.NewTicker(2 * time.Minute)
	defer ticker.Stop()
	for range ticker.C {
		l.evict(5 * time.Minute)
	}
}

func (l *rateLimiter) evict(ttl time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	cutoff := time.Now().Add(-ttl)
	for ip, b := range l.buckets {
		b.mu.Lock()
		stale := b.lastSeen.Before(cutoff)
		b.mu.Unlock()
		if stale {
			delete(l.buckets, ip)
		}
	}
}

// RateLimit returns middleware that enforces per-IP token bucket rate limiting.
// Returns HTTP 429 with Retry-After header when the limit is exceeded.
func RateLimit(cfg RateLimitConfig, log *zap.Logger) func(http.Handler) http.Handler {
	if !cfg.Enabled {
		return func(next http.Handler) http.Handler { return next }
	}
	lim := newRateLimiter(cfg)

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			ip := clientIP(r)
			if !lim.allow(ip) {
				log.Warn("rate limit exceeded",
					zap.String("ip", ip),
					zap.String("path", r.URL.Path),
					zap.String("request_id", RequestIDFromContext(r.Context())),
				)
				w.Header().Set("Retry-After", "1")
				http.Error(w, "429 Too Many Requests", http.StatusTooManyRequests)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// clientIP extracts the real client IP, honouring X-Forwarded-For.
func clientIP(r *http.Request) string {
	if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
		parts := strings.SplitN(xff, ",", 2)
		return strings.TrimSpace(parts[0])
	}
	host := r.RemoteAddr
	if i := strings.LastIndex(host, ":"); i != -1 {
		return host[:i]
	}
	return host
}
