# GoShield — TLS-Terminating Reverse Proxy with Identity Middleware

GoShield is a production-grade reverse proxy written in Go that demonstrates:

- **TLS termination** with TLS 1.2+ enforcement and strong cipher suites
- **JWT/Bearer token authentication** middleware with skip-path support
- **Path-prefix routing** with longest-prefix-match semantics
- **Structured logging** (JSON via zap) with per-request tracing
- **Prometheus metrics** — request count, latency histogram, active connections, auth failures
- **Graceful shutdown** on SIGINT/SIGTERM with configurable drain timeout
- **Health check** endpoint (`/healthz`) for load balancer probes

---

## Architecture

```
Client
  │
  ├── HTTP  :8080 ──┐
  └── HTTPS :8443 ──┤
                    │
             [TLS Termination]
                    │
              [Auth Middleware]  ← JWT Bearer token validation
                    │
             [Logger Middleware] ← Structured request tracing + Prometheus metrics
                    │
              [Path Router]      ← Longest-prefix-match routing
                    │
        ┌───────────┴───────────┐
   Upstream A              Upstream B
  :9001                   :9002
```

**Key networking concepts demonstrated:**

| Concept | Where |
|---------|-------|
| TCP listener + HTTP/1.1 | `net/http` server in `main.go` |
| TLS handshake + cipher negotiation | `tls.Config` in `main.go` |
| HTTP proxying (Director pattern) | `httputil.ReverseProxy` in `router.go` |
| X-Forwarded-For header | `buildDirector()` in `router.go` |
| JWT validation (HMAC-SHA256) | `middleware/auth.go` |
| Connection timeouts | `http.Transport` in `router.go` |
| Graceful drain | `server.Shutdown()` in `main.go` |

---

## Quick Start

### Prerequisites
- Go 1.22+
- OpenSSL (for cert generation)

### Run locally

```bash
# 1. Generate self-signed TLS certs
make certs

# 2. Start a dummy backend on port 9000
python3 -m http.server 9000 &

# 3. Build and run GoShield
make run

# 4. Test HTTP proxy
curl http://localhost:8080/

# 5. Test HTTPS proxy (self-signed cert)
curl -k https://localhost:8443/

# 6. Test with JWT auth
TOKEN=$(go run ./tools/gen-token/main.go)
curl -k -H "Authorization: Bearer $TOKEN" https://localhost:8443/api/v1/data

# 7. Check metrics
curl http://localhost:9090/metrics | grep goshield

# 8. Check health
curl http://localhost:8080/healthz
```

### Run tests

```bash
make test
```

---

## Configuration

```yaml
server:
  http_addr: ":8080"
  https_addr: ":8443"
  timeout: 30s

tls:
  cert_file: "certs/server.crt"
  key_file:  "certs/server.key"

routes:
  - path_prefix: "/api/v1"
    upstream: "http://localhost:9001"
    strip_path: false

auth:
  enabled: true
  jwt_secret: "your-secret"   # use env var in production
  issuer: "goshield"
  audience: "goshield-clients"
  skip_paths: ["/healthz", "/auth/login"]

telemetry:
  log_level: "info"
  metrics_addr: ":9090"
```

---

## Prometheus Metrics

| Metric | Type | Labels |
|--------|------|--------|
| `goshield_requests_total` | Counter | route, method, status |
| `goshield_request_duration_seconds` | Histogram | route, method |
| `goshield_active_connections` | Gauge | — |
| `goshield_upstream_errors_total` | Counter | route |
| `goshield_auth_failures_total` | Counter | reason |

---

## What This Demonstrates

**For Microsoft Entra SSE / networking security roles:**

- TLS termination with enforced minimum version and forward-secrecy cipher selection
- Identity middleware implementing JWT Bearer token validation — the same pattern used in OAuth2/OIDC access control systems
- Reverse proxy architecture equivalent to simplified Nginx/Envoy layer
- Structured observability: every request logged with method, path, status, latency, bytes
- Graceful shutdown ensuring in-flight requests complete before process exit
- Modular, well-defined interfaces: config, router, middleware, and telemetry are independent packages with clear boundaries

**Next steps (in progress):**
- [ ] mTLS support (client certificate authentication)
- [ ] Rate limiting middleware
- [ ] Envoy xDS control plane integration
- [ ] eBPF-based connection tracing
- [ ] Rust port of the core proxy loop
