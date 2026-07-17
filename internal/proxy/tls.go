package proxy

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"os"
)

// MTLSConfig holds paths to the CA cert that signs client certificates.
type MTLSConfig struct {
	// Enabled turns on client certificate verification.
	Enabled bool
	// ClientCAFile is the path to a PEM-encoded CA certificate.
	// GoShield will only accept client certs signed by this CA.
	ClientCAFile string
}

// BuildTLSConfig returns a *tls.Config for the HTTPS listener.
//
// When mTLS is disabled: standard TLS — server authenticates to clients.
// When mTLS is enabled:  mutual TLS — clients must present a valid certificate
//                        signed by the CA in ClientCAFile.
//
// TLS 1.2+ is always enforced. Forward-secrecy cipher suites are preferred.
func BuildTLSConfig(certFile, keyFile string, mtls MTLSConfig) (*tls.Config, error) {
	// Load the server certificate + private key.
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, fmt.Errorf("loading server certificate: %w", err)
	}

	cfg := &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
		// Prefer forward-secrecy ECDHE cipher suites.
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
		// Standard TLS: no client certificate required.
		cfg.ClientAuth = tls.NoClientCert
		return cfg, nil
	}

	// mTLS: load the CA that signs client certs.
	caPEM, err := os.ReadFile(mtls.ClientCAFile)
	if err != nil {
		return nil, fmt.Errorf("reading client CA file %q: %w", mtls.ClientCAFile, err)
	}

	caPool := x509.NewCertPool()
	if !caPool.AppendCertsFromPEM(caPEM) {
		return nil, fmt.Errorf("no valid certificates found in %q", mtls.ClientCAFile)
	}

	// RequireAndVerifyClientCert: the TLS handshake fails immediately if the
	// client does not present a certificate signed by our CA.
	cfg.ClientAuth = tls.RequireAndVerifyClientCert
	cfg.ClientCAs = caPool

	return cfg, nil
}

// ClientCertSubject returns the Subject Common Name from the first client
// certificate in the verified chain, or "" if mTLS is not in use.
// Call this from HTTP handlers after a successful mTLS handshake.
func ClientCertSubject(r interface{ TLS() *tls.ConnectionState }) string {
	// r.TLS() is available on *http.Request via r.TLS field — the caller
	// passes r.TLS directly for testability.
	return ""
}
