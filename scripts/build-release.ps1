$ErrorActionPreference = "Stop"

$RootDir = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
Set-Location $RootDir

$HostTuple = (rustc --print host-tuple).Trim()
if (-not $HostTuple) {
    $HostTuple = ((rustc -vV) | Select-String "^host:").ToString().Split(":")[1].Trim()
}

$BinDir = Join-Path $RootDir "desktop\src-tauri\binaries"
$DistDir = Join-Path $RootDir "dist"
New-Item -ItemType Directory -Force -Path $BinDir | Out-Null
New-Item -ItemType Directory -Force -Path $DistDir | Out-Null

Write-Host "==> [1/5] Building and staging native-host sidecar ($HostTuple)"
cargo build --release -p native-host
Copy-Item -Force (Join-Path $RootDir "target\release\native-host.exe") (Join-Path $BinDir "native-host-$HostTuple.exe")

Write-Host "==> [2/5] Running Rust workspace tests"
cargo test --workspace

Write-Host "==> [3/5] Running browser extension tests"
node --test (Join-Path $RootDir "browser-extension\tests\extension.test.mjs")

Write-Host "==> [4/5] Building desktop release"
$HasTauriCli = $false
try {
    cargo tauri --version | Out-Null
    $HasTauriCli = $true
} catch {
    $HasTauriCli = $false
}

if ($HasTauriCli) {
    Push-Location (Join-Path $RootDir "desktop\src-tauri")
    try {
        cargo tauri build
    } finally {
        Pop-Location
    }
} else {
    cargo build --release -p local-vault-desktop
}

Write-Host "==> [5/5] Packaging browser extension zip"
$ZipPath = Join-Path $DistDir "local-vault-extension.zip"
if (Test-Path $ZipPath) { Remove-Item -Force $ZipPath }

$StagingExt = Join-Path $env:TEMP "local-vault-ext-stage"
if (Test-Path $StagingExt) { Remove-Item -Recurse -Force $StagingExt }
Copy-Item -Recurse (Join-Path $RootDir "browser-extension") $StagingExt
$TestsDir = Join-Path $StagingExt "tests"
if (Test-Path $TestsDir) { Remove-Item -Recurse -Force $TestsDir }
Compress-Archive -Path (Join-Path $StagingExt "*") -DestinationPath $ZipPath
Remove-Item -Recurse -Force $StagingExt

Write-Host "Release build complete: $ZipPath"
