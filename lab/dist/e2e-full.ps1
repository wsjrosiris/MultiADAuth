$ErrorActionPreference = 'Continue'
Start-Transcript -Path 'C:\Temp\e2e-full.log' -Force
$cli = 'C:\Program Files\MultiAdAuth\multiad.exe'

Write-Host '=== 1. MULTIAD ADD + SYNC (WORKGROUP) ==='
'MaxPass2026!' | & $cli add --upn max@corp-b.local --dns 172.28.0.11 --kdc dc2.corp-b.local --password-stdin

Write-Host '=== 2. HTTP KERBEROS SPNEGO SSO ==='
curl.exe -sS -i --negotiate -u : http://app.corp-b.local/
Write-Host ''

Write-Host '=== 3. SMB KERBEROS FILE SHARE SSO ==='
cmd.exe /c 'net use \\dc2.corp-b.local\shared /delete /y >nul 2>&1'
cmd.exe /c 'type \\dc2.corp-b.local\shared\welcome.txt'
Write-Host ''

Write-Host '=== 4. KERBEROS TICKET CACHE ==='
& $cli tickets

Write-Host '=== 5. TEST-SSO DIAGNOSTIC ==='
& $cli test-sso http://app.corp-b.local

Write-Host '=== 6. LIVE LOCKSCREEN AD AUTH + SHADOW PROVISIONING + HANDOFF ==='
$pipe = New-Object System.IO.Pipes.NamedPipeClientStream('.', 'MultiAdAuth.Service.Pipe', [System.IO.Pipes.PipeDirection]::InOut)
$pipe.Connect(3000)
$sw = New-Object System.IO.StreamWriter($pipe)
$sw.AutoFlush = $true
$sr = New-Object System.IO.StreamReader($pipe)
$sw.WriteLine('{"command":"AuthenticateForLogon","lockscreenAuth":{"domain":"corp-b.local","username":"max","password":"MaxPass2026!","isUnlock":false}}')
$respJson = $sr.ReadLine()
$pipe.Dispose()
$resp = $respJson | ConvertFrom-Json
Write-Host "LockscreenAuth Success: $($resp.success) | Msg: $($resp.message)"
Write-Host "Mapped Local Shadow Account: $($resp.lockscreenAuthResult.localUsername) (SID: $($resp.lockscreenAuthResult.localUserSid))"
if ($resp.lockscreenAuthResult.localUsername) {
    net user $($resp.lockscreenAuthResult.localUsername) | Select-String 'User name|Benutzername|Local Group|Lokale Gruppen'
}

Stop-Transcript
