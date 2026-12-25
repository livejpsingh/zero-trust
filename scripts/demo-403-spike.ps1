# ZeroTrust-AI Live 403-Spike Auto-Revocation Demo (Windows PowerShell)
$ErrorActionPreference = "Stop"

$KeycloakTokenUrl = "http://localhost:8180/realms/zerotrust/protocol/openid-connect/token"
$GatewayUrl = "http://localhost:8080"

Write-Host "1. Obtaining OIDC access token for 'alice' (USER, tenant-alpha)..." -ForegroundColor Cyan
$tokenResp = Invoke-RestMethod -Method Post -Uri $KeycloakTokenUrl -ContentType "application/x-www-form-urlencoded" -Body @{
    client_id  = "zerotrust-console"
    grant_type = "password"
    username   = "alice"
    password   = "Password123!"
}
$token = $tokenResp.access_token
$headers = @{ Authorization = "Bearer $token" }

Write-Host "2. Verifying normal access to /api/v1/domain/resource (expect 200 OK)..." -ForegroundColor Cyan
$res = Invoke-RestMethod -Method Get -Uri "$GatewayUrl/api/v1/domain/resource" -Headers $headers
Write-Host ("   OK -> Tenant: {0}, JTI: {1}" -f $res.tenantId, $res.jti) -ForegroundColor Green

Write-Host "3. Triggering 5x 403 Forbidden spikes on /api/v1/domain/admin-action..." -ForegroundColor Yellow
for ($i = 1; $i -le 5; $i++) {
    try {
        Invoke-WebRequest -Method Get -Uri "$GatewayUrl/api/v1/domain/admin-action" -Headers $headers -UseBasicParsing | Out-Null
    } catch {
        $code = [int]$_.Exception.Response.StatusCode
        Write-Host ("   Attempt {0}/5 -> HTTP {1}" -f $i, $code)
    }
}

Write-Host "4. Waiting 2s for risk-scoring-worker to write revoked:jti:{jti} to Redis..." -ForegroundColor Cyan
Start-Sleep -Seconds 2

Write-Host "5. Re-testing /api/v1/domain/resource with the SAME token (expect 401 Unauthorized)..." -ForegroundColor Cyan
try {
    Invoke-WebRequest -Method Get -Uri "$GatewayUrl/api/v1/domain/resource" -Headers $headers -UseBasicParsing | Out-Null
    Write-Host "   ERROR: Expected 401 Unauthorized but request succeeded!" -ForegroundColor Red
    exit 1
} catch {
    $finalCode = [int]$_.Exception.Response.StatusCode
    if ($finalCode -eq 401) {
        Write-Host "   SUCCESS: Gateway blocked revoked JTI immediately with HTTP 401 Unauthorized!" -ForegroundColor Green
    } else {
        Write-Host ("   Unexpected status: HTTP {0}" -f $finalCode) -ForegroundColor Red
        exit 1
    }
}
