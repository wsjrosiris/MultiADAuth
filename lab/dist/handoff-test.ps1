Start-Transcript -Path 'C:\Temp\handoff-test.log' -Force
whoami
$pipe = New-Object System.IO.Pipes.NamedPipeClientStream('.', 'MultiAdAuth.Service.Pipe', [System.IO.Pipes.PipeDirection]::InOut)
$pipe.Connect(3000)
$sw = New-Object System.IO.StreamWriter($pipe); $sw.AutoFlush = $true
$sr = New-Object System.IO.StreamReader($pipe)
$sw.WriteLine('{"command":"ClaimLogonHandoff"}')
$claim = $sr.ReadLine() | ConvertFrom-Json
$pipe.Dispose()
Write-Host "Claim Success: $($claim.success) | Profile UPN: $($claim.handoffPayload.profile.upn) | Realm: $($claim.handoffPayload.profile.realm)"
Stop-Transcript
