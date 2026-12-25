#Requires -Version 5.1
[CmdletBinding()]
param(
    [switch]$Tests,
    [string]$Target = ""
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $root

$cargo = Get-Command cargo -ErrorAction SilentlyContinue
if (-not $cargo) {
    Write-Error "cargo was not found. Install the Rust toolchain from https://rustup.rs and run this again."
    exit 1
}

$targetArgs = @()
$outDir = Join-Path "target" "release"
if ($Target -ne "") {
    $targetArgs = @("--target", $Target)
    $outDir = Join-Path (Join-Path "target" $Target) "release"
}

if ($Tests) {
    Write-Host "running tests"
    & cargo test --workspace @targetArgs
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}

Write-Host "building suspicious detection"
& cargo build --release -p sdetect @targetArgs
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

$bin = Join-Path "bin" "win"
if ($Target -ne "" -and $Target -notlike "*windows*") {
    $bin = Join-Path "bin" "linux"
}
if (-not (Test-Path $bin)) { New-Item -ItemType Directory -Path $bin -Force | Out-Null }

$exe = Join-Path $outDir "sdetect.exe"
if (-not (Test-Path $exe)) { $exe = Join-Path $outDir "sdetect" }
Copy-Item $exe $bin -Force

Write-Host ""
Write-Host "binaries:"
Get-ChildItem $bin -File | Format-Table Name, Length, LastWriteTime

Write-Host ""
Write-Host "copy the $bin folder to the removable drive, then run sdetect.exe on the workstation as administrator."
