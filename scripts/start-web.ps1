# Starts the Dynamic Cipher Lab web application on this computer only: http://127.0.0.1:5288
# Usage: scripts/start-web.ps1 [-Port 5288] [-SkipUiBuild]
# Needs the .NET 10 SDK and Node.js 20+. Stop it with Ctrl+C.
param([int]$Port = 5288, [switch]$SkipUiBuild)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
if (-not $SkipUiBuild) {
    Push-Location (Join-Path $root 'web')
    try {
        if (-not (Test-Path 'node_modules')) { npm ci --no-audit --no-fund; if ($LASTEXITCODE) { throw 'npm ci failed' } }
        npm run build; if ($LASTEXITCODE) { throw 'UI build failed' }
    } finally { Pop-Location }
}
Write-Host "Dynamic Cipher Lab: open http://127.0.0.1:$Port in a browser (loopback only)."
dotnet run --project (Join-Path $root 'src/DCL.Api') -c Release -- --urls "http://127.0.0.1:$Port"
