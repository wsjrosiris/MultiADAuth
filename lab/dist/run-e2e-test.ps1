# End-to-End Verification Script inside win-client
$ErrorActionPreference = "Stop"
$cli = "C:\Program Files\MultiAdAuth\multiad.exe"

Write-Host "=== 1. Machine Status ===" -ForegroundColor Cyan
& $cli status

Write-Host "`n=== 2. Add Untrusted AD (corp-b.local) with Split-DNS ===" -ForegroundColor Cyan
"MaxPass2026!" | & $cli add --upn max@corp-b.local --dns 172.28.0.11 --kdc 172.28.0.11 --password-stdin

Write-Host "`n=== 3. SSO Diagnostics ===" -ForegroundColor Cyan
& $cli test-sso http://app.corp-b.local

Write-Host "`n=== 4. Test HTTP Negotiate / Kerberos SSO ===" -ForegroundColor Cyan
$resp = Invoke-WebRequest -Uri "http://app.corp-b.local/" -UseDefaultCredentials -UseBasicParsing
Write-Host "HTTP Status: $($resp.StatusCode)"
Write-Host "HTTP Body:   $($resp.Content)"

Write-Host "`n=== 5. Test SMB Share SSO ===" -ForegroundColor Cyan
Get-Content "\\files.corp-b.local\shared\welcome.txt"

Write-Host "`n=== 6. Kerberos Ticket Cache ===" -ForegroundColor Cyan
& $cli tickets
