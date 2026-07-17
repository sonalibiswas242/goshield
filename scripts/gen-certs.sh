#!/bin/bash
# gen-certs.sh — generate TLS certs for GoShield development (server + mTLS client).
set -euo pipefail

CERT_DIR="certs"
mkdir -p "$CERT_DIR"

echo "==> Generating CA key and certificate..."
openssl genrsa -out "$CERT_DIR/ca.key" 4096
openssl req -new -x509 -key "$CERT_DIR/ca.key" -out "$CERT_DIR/ca.crt" -days 365 -nodes \
  -subj "/C=US/O=GoShield/CN=GoShield CA"

echo "==> Generating server key and CSR..."
openssl genrsa -out "$CERT_DIR/server.key" 4096
openssl req -new -key "$CERT_DIR/server.key" -out "$CERT_DIR/server.csr" \
  -subj "/C=US/O=GoShield/CN=localhost"

echo "==> Signing server certificate with CA..."
openssl x509 -req -in "$CERT_DIR/server.csr" -CA "$CERT_DIR/ca.crt" -CAkey "$CERT_DIR/ca.key" \
  -CAcreateserial -out "$CERT_DIR/server.crt" -days 365 \
  -extfile <(printf "subjectAltName=DNS:localhost,IP:127.0.0.1")

echo "==> Generating client key and CSR (for mTLS testing)..."
openssl genrsa -out "$CERT_DIR/client.key" 4096
openssl req -new -key "$CERT_DIR/client.key" -out "$CERT_DIR/client.csr" \
  -subj "/C=US/O=GoShield/CN=test-client"

echo "==> Signing client certificate with CA..."
openssl x509 -req -in "$CERT_DIR/client.csr" -CA "$CERT_DIR/ca.crt" -CAkey "$CERT_DIR/ca.key" \
  -CAcreateserial -out "$CERT_DIR/client.crt" -days 365

echo ""
echo "Generated:"
echo "  $CERT_DIR/ca.crt        — CA certificate (trust anchor)"
echo "  $CERT_DIR/server.crt/key — server TLS certificate"
echo "  $CERT_DIR/client.crt/key — client certificate for mTLS testing"
echo ""
echo "To test mTLS with curl:"
echo "  curl --cacert $CERT_DIR/ca.crt --cert $CERT_DIR/client.crt --key $CERT_DIR/client.key https://localhost:8443/"
