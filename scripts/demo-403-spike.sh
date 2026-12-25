#!/usr/bin/env bash
set -euo pipefail

KEYCLOAK_TOKEN_URL="http://localhost:8180/realms/zerotrust/protocol/openid-connect/token"
GATEWAY_URL="http://localhost:8080"

echo "1. Obtaining OIDC access token for 'alice' (USER, tenant-alpha)..."
TOKEN=$(curl -sf -X POST "$KEYCLOAK_TOKEN_URL" \
  -H "Content-Type: application/x-www-form-urlencoded" \
  -d "client_id=zerotrust-console" \
  -d "grant_type=password" \
  -d "username=alice" \
  -d "password=Password123!" | sed -n 's/.*"access_token":"\([^"]*\)".*/\1/p')

echo "2. Verifying normal access to /api/v1/domain/resource (expect 200)..."
STATUS=$(curl -s -o /dev/null -w "%{http_code}" -H "Authorization: Bearer $TOKEN" "$GATEWAY_URL/api/v1/domain/resource")
echo "   HTTP $STATUS"

echo "3. Triggering 5x 403 Forbidden spikes on /api/v1/domain/admin-action..."
for i in {1..5}; do
  CODE=$(curl -s -o /dev/null -w "%{http_code}" -H "Authorization: Bearer $TOKEN" "$GATEWAY_URL/api/v1/domain/admin-action")
  echo "   Attempt $i/5 -> HTTP $CODE"
done

echo "4. Waiting 2s for risk-scoring-worker to revoke JTI in Redis..."
sleep 2

echo "5. Re-testing /api/v1/domain/resource with the SAME token (expect 401)..."
FINAL_CODE=$(curl -s -o /dev/null -w "%{http_code}" -H "Authorization: Bearer $TOKEN" "$GATEWAY_URL/api/v1/domain/resource")
if [ "$FINAL_CODE" = "401" ]; then
  echo "   SUCCESS: Gateway blocked revoked JTI immediately with HTTP 401 Unauthorized!"
else
  echo "   ERROR: Expected 401 but got HTTP $FINAL_CODE"
  exit 1
fi
