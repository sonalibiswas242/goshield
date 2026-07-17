package middleware

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net/http"
	"os"

	"go.uber.org/zap"
)

// MTLSConfig controls mutual TLS client authentication.
type MTLSConfig struct {
	Enabled          bool
	CAFile           string // PEM-encoded CA bundle that signs trusted client certs
	RequireAndVerify bool   // if true, reject connections without a valid client cert
}

const peerCertKey contextKey = "mtls_peer_cert"

// PeerCertFromContext retrieves the validated client certificate from context.
func PeerCertFromContext(ctx context.Context) *x509.Certificate {
	cert, _ := ctx.Value(peerCertKey).(*x509.Certificate)
	return cert
}

// BuildTLSConfig returns a *tls.Config for the HTTPS server with optional mTLS.
func BuildTLSConfig(certFile, keyFile string, mtls MTLSConfig) (*tls.Config, error) {
	serverCert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, fmt.Errorf("loading server TLS keypair: %w", err)
	}

	cfg := &tls.Config{
		Certificates:             []tls.Certificate{serverCert},
		MinVersion:               tls.VersionTLS12,
		PreferServerCipherSuites: true,
		CipherSuites: []uint16{
			tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305,
			tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305,
		},
	}

	if !mtls.Enabled {
		return cfg, nil
	}

	caCert, err := os.ReadFile(mtls.CAFile)
	if err != nil {
		return nil, fmt.Errorf("reading CA file %q: %w", mtls.CAFile, err)
	}

	caPool := x509.NewCertPool()
	if !caPool.AppendCertsFromPEM(caCert) {
		return nil, fmt.Errorf("no valid PEM certs in CA file %q", mtls.CAFile)
	}

	cfg.ClientCAs = caPool
	if mtls.RequireAndVerify {
		cfg.ClientAuth = tls.RequireAndVerifyClientCert
	} else {
		cfg.ClientAuth = tls.RequestClientCert
	}

	return cfg, nil
}

// MTLSInfo injects the verified client certificate into the request context.
// Must run after TLS termination on the HTTPS server.
func MTLSInfo(log *zap.Logger) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
				next.ServeHTTP(w, r)
				return
			}

			clientCert := r.TLS.PeerCertificates[0]
			log.Info("mTLS: client certificate accepted",
				zap.String("subject", clientCert.Subject.CommonName),
				zap.String("issuer", clientCert.Issuer.CommonName),
				zap.Time("not_after", clientCert.NotAfter),
				zap.String("request_id", RequestIDFromContext(r.Context())),
			)

			ctx := context.WithValue(r.Context(), peerCertKey, clientCert)
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

// RequireMTLS rejects requests without a valid client certificate (HTTP 403).
// Place after MTLSInfo in the middleware chain.
func RequireMTLS(log *zap.Logger) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if PeerCertFromContext(r.Context()) == nil {
				log.Warn("mTLS: rejected — no client certificate",
					zap.String("path", r.URL.Path),
					zap.String("remote", r.RemoteAddr),
					zap.String("request_id", RequestIDFromContext(r.Context())),
				)
				http.Error(w, "Forbidden: client certificate required", http.StatusForbidden)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}
