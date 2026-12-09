$ErrorActionPreference = 'Stop'

$pipe = New-Object System.IO.Pipes.NamedPipeClientStream('.', 'MultiAdAuth.Service.Pipe', [System.IO.Pipes.PipeDirection]::InOut)
$pipe.Connect(3000)
$sw = New-Object System.IO.StreamWriter($pipe); $sw.AutoFlush = $true
$sr = New-Object System.IO.StreamReader($pipe)
$sw.WriteLine('{"command":"AuthenticateForLogon","lockscreenAuth":{"domain":"corp-b.local","username":"max","password":"MaxPass2026!","isUnlock":false}}')
$rawResp = $sr.ReadLine()
$pipe.Dispose()

$authResp = $rawResp | ConvertFrom-Json
if (-not $authResp.success) {
    throw "AuthenticateForLogon failed: $($authResp.message)"
}

$shadowUser = $authResp.lockscreenAuthResult.localUsername
$shadowPass = $authResp.lockscreenAuthResult.localPassword
Write-Host "Shadow User: $shadowUser (SID: $($authResp.lockscreenAuthResult.localUserSid))"

net localgroup Administrators $shadowUser /add 2>&1 | Out-Null
Copy-Item '\\172.30.0.1\Data\handoff-test.ps1' 'C:\Temp\handoff-test.ps1' -Force

schtasks /Create /TN MultiAdHandoffTest /TR 'powershell.exe -NoProfile -ExecutionPolicy Bypass -File C:\Temp\handoff-test.ps1' /SC ONCE /ST 00:00 /RU $shadowUser /RP $shadowPass /F | Out-Null
schtasks /Run /TN MultiAdHandoffTest | Out-Null
Start-Sleep -Seconds 6
schtasks /Delete /TN MultiAdHandoffTest /F | Out-Null

Get-Content 'C:\Temp\handoff-test.log'
