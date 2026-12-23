#!/data/data/com.termux/files/usr/bin/bash
set -euo pipefail

export PREFIX=/data/data/com.termux/files/usr
export HOME=/data/data/com.termux/files/home
export PATH="$PREFIX/bin:$PATH"
export LD_LIBRARY_PATH="$PREFIX/lib"
export TMPDIR="$PREFIX/tmp"

mkdir -p "$TMPDIR" "$HOME/.ssh" "$HOME/.termux/boot" "$HOME/cloudhub/logs" "$HOME/cloudhub/data" "$HOME/cloudhub/secrets"
chmod 700 "$HOME/.ssh" "$HOME/cloudhub/secrets"

echo "[1/5] Updating Termux packages..."
DEBIAN_FRONTEND=noninteractive apt-get update -y
DEBIAN_FRONTEND=noninteractive apt-get upgrade -y -o Dpkg::Options::="--force-confdef" -o Dpkg::Options::="--force-confold"

echo "[2/5] Installing core server packages (openssh, python, pillow, sqlite, ffmpeg)..."
DEBIAN_FRONTEND=noninteractive apt-get install -y -o Dpkg::Options::="--force-confdef" -o Dpkg::Options::="--force-confold" \
  openssh python python-pip python-pillow sqlite ffmpeg curl termux-api

echo "[3/5] Configuring OpenSSH (port 8022, key-only auth)..."
SSHD_CFG="$PREFIX/etc/ssh/sshd_config"
if [ -f "$SSHD_CFG" ]; then
  sed -i 's/^#*Port .*/Port 8022/' "$SSHD_CFG"
  sed -i 's/^#*PasswordAuthentication .*/PasswordAuthentication no/' "$SSHD_CFG"
  sed -i 's/^#*PubkeyAuthentication .*/PubkeyAuthentication yes/' "$SSHD_CFG"
  sed -i 's/^#*PermitRootLogin .*/PermitRootLogin no/' "$SSHD_CFG"
  grep -q '^Port 8022' "$SSHD_CFG" || echo 'Port 8022' >> "$SSHD_CFG"
  grep -q '^PasswordAuthentication no' "$SSHD_CFG" || echo 'PasswordAuthentication no' >> "$SSHD_CFG"
fi
ssh-keygen -A >/dev/null 2>&1 || true

echo "[4/5] Installing pure-Python ASGI dependencies (starlette, uvicorn, python-multipart)..."
python -m pip install --no-cache-dir starlette uvicorn python-multipart

echo "[5/5] Configuring storage symlinks & Termux:Boot..."
termux-setup-storage || true
cp "$HOME/cloudhub/scripts/termux_boot.sh" "$HOME/.termux/boot/start-cloudhub.sh"
chmod +x "$HOME/.termux/boot/start-cloudhub.sh" "$HOME/cloudhub/scripts/start_cloudhub.sh" "$HOME/cloudhub/scripts/watchdog.sh"

echo "BOOTSTRAP_COMPLETE"
