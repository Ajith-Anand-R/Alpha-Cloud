param(
  [string]$HostIp = "192.168.29.30",
  [int]$SshPort = 8022,
  [string]$SshUser = "u0_a218",
  [switch]$Build
)

$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $PSScriptRoot
$SshKey = Join-Path $env:USERPROFILE ".ssh\cloudhub_ed25519"
$RustBin = Join-Path $RepoRoot "rust-server\target\aarch64-linux-android\release\alpha-cloud"

if ($Build -or -not (Test-Path $RustBin)) {
  Write-Host "[1/4] Building Alpha Cloud ARM64 Rust binary..."
  & (Join-Path $PSScriptRoot "build_android.ps1")
} else {
  Write-Host "[1/4] Using existing binary: $RustBin"
}

Write-Host "[2/4] Uploading binary & scripts to $SshUser@${HostIp}:$SshPort..."
scp -i $SshKey -P $SshPort -o StrictHostKeyChecking=no $RustBin "${SshUser}@${HostIp}:~/cloudhub/alpha-cloud.new"
if ($LASTEXITCODE -ne 0) { throw "Failed uploading alpha-cloud binary ($LASTEXITCODE)" }
scp -i $SshKey -P $SshPort -o StrictHostKeyChecking=no `
  (Join-Path $PSScriptRoot "start_cloudhub.sh") `
  (Join-Path $PSScriptRoot "watchdog.sh") `
  (Join-Path $PSScriptRoot "termux_boot.sh") `
  "${SshUser}@${HostIp}:~/cloudhub/scripts/"
if ($LASTEXITCODE -ne 0) { throw "Failed uploading scripts ($LASTEXITCODE)" }

Write-Host "[3/4] Swapping binary and restarting Alpha Cloud (Rust)..."
$remote = @'
set -euo pipefail
export PREFIX=/data/data/com.termux/files/usr
export HOME=/data/data/com.termux/files/home
export PATH="$PREFIX/bin:$PATH"
export LD_LIBRARY_PATH="$PREFIX/lib"
cd "$HOME/cloudhub"
sed -i 's/\r$//' scripts/*.sh
chmod +x alpha-cloud.new scripts/*.sh
if [ -f data/cloudhub.pid ]; then
  kill "$(cat data/cloudhub.pid)" 2>/dev/null || true
fi
pkill -TERM -f "/cloudhub/alpha-cloud" 2>/dev/null || true
for _ in 1 2 3 4 5; do
  if ! pgrep -f "/cloudhub/alpha-cloud" >/dev/null 2>&1; then
    break
  fi
  sleep 1
done
if pgrep -f "/cloudhub/alpha-cloud" >/dev/null 2>&1; then
  pkill -9 -f "/cloudhub/alpha-cloud" 2>/dev/null || true
  sleep 1
fi
rm -f data/cloudhub.pid
if [ -f data/cloudhub.db ]; then
  cp -f data/cloudhub.db data/cloudhub.db.bak_latest
  [ -f data/cloudhub.db-wal ] && cp -f data/cloudhub.db-wal data/cloudhub.db-wal.bak_latest || true
  [ -f data/cloudhub.db-shm ] && cp -f data/cloudhub.db-shm data/cloudhub.db-shm.bak_latest || true
fi
if [ -f alpha-cloud ]; then
  cp -f alpha-cloud alpha-cloud.prev
fi
mv -f alpha-cloud.new alpha-cloud
bash scripts/start_cloudhub.sh --with-watchdog
sleep 1.5
curl -fsS http://127.0.0.1:8090/api/health
echo ""
'@
$remote = $remote -replace "`r`n", "`n"
$remoteSh = Join-Path $env:TEMP "alpha_rust_deploy.sh"
[System.IO.File]::WriteAllText($remoteSh, $remote, (New-Object System.Text.UTF8Encoding($false)))
scp -i $SshKey -P $SshPort -o StrictHostKeyChecking=no $remoteSh "${SshUser}@${HostIp}:~/alpha_rust_deploy.sh"
if ($LASTEXITCODE -ne 0) { throw "Failed uploading deploy script ($LASTEXITCODE)" }
ssh -i $SshKey -p $SshPort -o StrictHostKeyChecking=no "${SshUser}@${HostIp}" "bash ~/alpha_rust_deploy.sh && rm -f ~/alpha_rust_deploy.sh"
if ($LASTEXITCODE -ne 0) { throw "Remote deploy script failed ($LASTEXITCODE)" }

Write-Host "[4/4] Deployed Alpha Cloud (Rust) cleanly."
