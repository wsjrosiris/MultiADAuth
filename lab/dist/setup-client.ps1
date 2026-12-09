# Run inside win-client as Administrator
$ErrorActionPreference = "Stop"

$targetDir = "C:\Program Files\MultiAdAuth"
New-Item -ItemType Directory -Path $targetDir -Force | Out-Null

$srcDir = "\\host.lan\Data\app"
if (-not (Test-Path $srcDir)) {
    $srcDir = "D:\app"
}

Copy-Item "$srcDir\*" $targetDir -Recurse -Force

# Install & start Windows Service
& "$targetDir\MultiAdAuth.Service.exe" --install

# Configure Lockscreen domain list & Credential Provider
& "$targetDir\multiad.exe" lockscreen domains corp-b.local,ad1.lab
& "$targetDir\multiad.exe" lockscreen install --dll "$targetDir\MultiAdAuth.CredentialProvider.dll" --agent "$targetDir\MultiAdAuth.Agent.exe"

Write-Host "MultiAdAuth installed in $targetDir" -ForegroundColor Green
