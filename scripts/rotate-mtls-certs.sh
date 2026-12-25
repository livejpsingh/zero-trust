#!/usr/bin/env bash
set -euo pipefail

# Issues and renews short-lived (24h) internal mTLS certificates from step-ca
# for Spring Boot SslBundles (reload-on-update: true).
CA_URL="${STEP_CA_URL:-https://localhost:9443}"
CERT_DIR="${CERT_DIR:-./certs}"
mkdir -p "$CERT_DIR"

echo "Bootstrapping step-ca root certificate..."
step ca root "$CERT_DIR/root_ca.crt" --ca-url "$CA_URL" --insecure || true

for SVC in api-gateway protected-domain-service identity-governance-service audit-stream-service risk-scoring-worker; do
  echo "Issuing short-lived mTLS certificate (24h) for $SVC..."
  step ca certificate "$SVC" "$CERT_DIR/$SVC.crt" "$CERT_DIR/$SVC.key" \
    --ca-url "$CA_URL" \
    --root "$CERT_DIR/root_ca.crt" \
    --provisioner zerotrust-acme \
    --not-after 24h \
    --force || true
done

echo "Short-lived mTLS certificates ready in $CERT_DIR"
