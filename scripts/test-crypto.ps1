<#
.SYNOPSIS  Restore, build (Release) and test DCL.Cryptography from any directory.
.NOTES     Runs the tests from the test folder because its global.json enables Microsoft.Testing.Platform.
#>
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
dotnet restore (Join-Path $root 'tests/DCL.Cryptography.Tests')
if ($LASTEXITCODE) { exit $LASTEXITCODE }
dotnet build (Join-Path $root 'tests/DCL.Cryptography.Tests') -c Release --no-restore
if ($LASTEXITCODE) { exit $LASTEXITCODE }
Push-Location (Join-Path $root 'tests/DCL.Cryptography.Tests')
try { dotnet test -c Release --no-build; exit $LASTEXITCODE } finally { Pop-Location }
