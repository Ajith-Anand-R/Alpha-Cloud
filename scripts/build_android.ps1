param(
  [switch]$Deploy
)

$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $PSScriptRoot
$RustDir = Join-Path $RepoRoot "rust-server"
$NdkBin = "$env:LOCALAPPDATA\Android\Sdk\ndk\28.2.13676358\toolchains\llvm\prebuilt\windows-x86_64\bin"

$UserPath = [Environment]::GetEnvironmentVariable("Path", "User")
$MachPath = [Environment]::GetEnvironmentVariable("Path", "Machine")
$WinLibs = (($UserPath + ";" + $MachPath) -split ";" | Where-Object { $_ -match "WinLibs|mingw" } | Select-Object -First 1)
if (-not $WinLibs) {
  $found = Get-ChildItem "$env:LOCALAPPDATA\Microsoft\WinGet\Packages" -Recurse -Filter "dlltool.exe" -ErrorAction SilentlyContinue | Select-Object -First 1
  if ($found) { $WinLibs = $found.DirectoryName }
}
$env:PATH = "$env:USERPROFILE\.cargo\bin;$WinLibs;$NdkBin;$env:PATH"
$env:CC_aarch64_linux_android = "$NdkBin\aarch64-linux-android28-clang.cmd"
$env:CXX_aarch64_linux_android = "$NdkBin\aarch64-linux-android28-clang++.cmd"
$env:AR_aarch64_linux_android = "$NdkBin\llvm-ar.exe"
$env:CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER = "$NdkBin\aarch64-linux-android28-clang.cmd"

Write-Host "[1/2] Cross-compiling Alpha Cloud (aarch64-linux-android release)..."
Push-Location $RustDir
try {
  cargo build --locked --release --target aarch64-linux-android
  if ($LASTEXITCODE -ne 0) { throw "cargo build failed with exit code $LASTEXITCODE" }
} finally {
  Pop-Location
}

$Bin = Join-Path $RustDir "target\aarch64-linux-android\release\alpha-cloud"
$SizeMb = [math]::Round((Get-Item $Bin).Length / 1MB, 2)
Write-Host "[2/2] Built cleanly: $Bin ($SizeMb MB)"
