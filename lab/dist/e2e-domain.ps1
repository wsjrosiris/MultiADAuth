$ErrorActionPreference = 'Continue'
Start-Transcript -Path 'C:\Temp\e2e-domain.log' -Force
$cli = 'C:\Program Files\MultiAdAuth\multiad.exe'

Write-Host '=== 1. DOMAIN-JOINED STATUS ==='
whoami
& $cli status

Write-Host '=== 2. ADD UNTRUSTED AD (corp-b.local) AS AD1\alice ==='
'MaxPass2026!' | & $cli add --upn max@corp-b.local --dns 172.28.0.11 --kdc dc2.corp-b.local --password-stdin

Write-Host '=== 3. HTTP KERBEROS SPNEGO SSO TO UNTRUSTED CORP-B.LOCAL ==='
curl.exe -sS -i --negotiate -u : http://app.corp-b.local/
Write-Host ''

Write-Host '=== 4. SMB KERBEROS FILE SHARE SSO TO UNTRUSTED CORP-B.LOCAL ==='
cmd.exe /c 'net use \\dc2.corp-b.local\shared /delete /y >nul 2>&1'
cmd.exe /c 'type \\dc2.corp-b.local\shared\welcome.txt'
Write-Host ''

Write-Host '=== 5. KERBEROS TICKET CACHE (BOTH AD1.LAB AND CORP-B.LOCAL!) ==='
& $cli tickets

Stop-Transcript
