# Builds the host with DAP_DIVERGENCE=0 to prove every guarded upstream edit still compiles back to stock RAD,
# then rebuilds normally.
$ErrorActionPreference = "Stop"
Set-Location "$PSScriptRoot\.."
.\build.bat raddbg_dapd clang release no_meta dap_divergence_off
if ($LASTEXITCODE -ne 0) { throw "build with DAP_DIVERGENCE=0 failed" }
.\build.bat raddbg_dapd clang release no_meta
if ($LASTEXITCODE -ne 0) { throw "normal build failed" }
Write-Host "divergence check ok"