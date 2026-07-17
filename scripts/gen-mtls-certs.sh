#!/bin/bash
# gen-mtls-certs.sh — generate CA + client certificates for mTLS testing.
#
# This creates:
#   certs/ca.crt          — The CA certificate (give this to GoShield)
#   certs/ca.key          — The CA private key (keep secret)
#   certs/client.crt      — A client certificate signed by the CA
#   certs/client.key      — The client private key
#
# Usage:
#   bash scripts/gen-mtls-certs.sh
#   # Then test with:
#   curl -k --cert certs/client.crt --key certs/client.key https://localhost:8443/
set -euo pipefail

CERT_DIR="certs"
mkdir -p "$CERT_DIR"

echo "==> 1. Generating CA key and self-signed certificate..."
openssl req -x509 \
  -newkey rsa:4096 \
  -keyout "$CERT_DIR/ca.key" \
  -out    "$CERT_DIR/ca.crt" \
  -sha256 \
  -days   3650 \
  -nodes \
  -subj   "/C=US/O=GoShield/CN=GoShield CA"

echo "==> 2. Generating client key..."
openssl genrsa -out "$CERT_DIR/client.key" 4096

echo "==> 3. Creating client Certificate Signing Request (CSR)..."
openssl req -new \
  -key  "$CERT_DIR/client.key" \
  -out  "$CERT_DIR/client.csr" \
  -subj "/C=US/O=GoShield/CN=test-client"

echo "==> 4. Signing client certificate with the CA..."
openssl x509 -req \
  -in     "$CERT_DIR/client.csr" \
  -CA     "$CERT_DIR/ca.crt" \
  -CAkey  "$CERT_DIR/ca.key" \
  -CAcreateserial \
  -out    "$CERT_DIR/client.crt" \
  -days   365 \
  -sha256

rm -f "$CERT_DIR/client.csr"

echo ""
echo "Done! Files created:"
echo "  $CERT_DIR/ca.crt       — add this as tls.client_ca_file in goshield.yaml"
echo "  $CERT_DIR/client.crt   — use with: curl --cert certs/client.crt --key certs/client.key"
echo "  $CERT_DIR/client.key"
echo ""
echo "Test mTLS:"
echo "  curl -k --cert certs/client.crt --key certs/client.key https://localhost:8443/healthz"
echo "  curl -k https://localhost:8443/healthz  # should fail: no client cert"
