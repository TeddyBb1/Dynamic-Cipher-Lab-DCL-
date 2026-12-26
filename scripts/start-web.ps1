# Starts the Dynamic Cipher Lab web application on this computer only: http://127.0.0.1:5288
# Usage: scripts/start-web.ps1 [-Port 5288] [-SkipUiBuild]
# Needs the .NET 10 SDK (on PATH or in the per-user folder ~/.dotnet) and Node.js 20.19+. Stop it with Ctrl+C.
param([int]$Port = 5288, [switch]$SkipUiBuild)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot

# The first dotnet that really has a .NET 10 SDK: a machine can have only runtimes on PATH and the SDK in the per-user folder.
$dotnet = @('dotnet', (Join-Path $HOME '.dotnet/dotnet')) |
    Where-Object { Get-Command $_ -ErrorAction SilentlyContinue } |
    Where-Object { (& $_ --list-sdks) -match '^10\.' } |
    Select-Object -First 1
if (-not $dotnet) { throw 'The .NET 10 SDK was not found on PATH or in ~/.dotnet. Install it from https://dotnet.microsoft.com/download' }

if (-not $SkipUiBuild) {
    if (-not (Get-Command npm -ErrorAction SilentlyContinue)) { throw 'Node.js (npm) was not found on PATH. Install it from https://nodejs.org' }
    Push-Location (Join-Path $root 'web')
    try {
        if (-not (Test-Path 'node_modules')) { npm ci --no-audit --no-fund; if ($LASTEXITCODE) { throw 'npm ci failed' } }
        npm run build; if ($LASTEXITCODE) { throw 'UI build failed' }
    } finally { Pop-Location }
}
$project = Join-Path $root 'src/DCL.Api'
& $dotnet build $project -c Release --nologo -v quiet
if ($LASTEXITCODE) { throw 'Server build failed' }
Write-Host "Dynamic Cipher Lab: open http://127.0.0.1:$Port in a browser (loopback only)."
& $dotnet (Join-Path $project 'bin/Release/net10.0/dcl-web.dll') --urls "http://127.0.0.1:$Port"
