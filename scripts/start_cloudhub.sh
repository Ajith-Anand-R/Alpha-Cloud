#!/data/data/com.termux/files/usr/bin/bash
set -euo pipefail

export PREFIX=/data/data/com.termux/files/usr
export HOME=/data/data/com.termux/files/home
export PATH="$PREFIX/bin:$PATH"
export LD_LIBRARY_PATH="$PREFIX/lib"
export TMPDIR="$PREFIX/tmp"

APP_DIR="$HOME/cloudhub"
LOG_DIR="$APP_DIR/logs"
DATA_DIR="$APP_DIR/data"
PID_FILE="$DATA_DIR/cloudhub.pid"
LOG_FILE="$LOG_DIR/cloudhub.log"
CF_PID_FILE="$DATA_DIR/cloudflared.pid"
CF_LOG_FILE="$LOG_DIR/cloudflared.log"
CF_URL_FILE="$DATA_DIR/cloudflare_url.txt"
RUST_BIN="$APP_DIR/alpha-cloud"

mkdir -p "$LOG_DIR" "$DATA_DIR"

rotate_log() {
  local f="$1"
  local max_bytes=$((5 * 1024 * 1024))
  if [ -f "$f" ]; then
    local sz
    sz=$(wc -c < "$f" || echo 0)
    if [ "$sz" -gt "$max_bytes" ]; then
      mv -f "$f" "${f}.1"
      : > "$f"
    fi
  fi
}

termux-wake-lock >/dev/null 2>&1 || true

# 1. OpenSSH server
if ! pgrep -x sshd >/dev/null 2>&1; then
  sshd || true
fi

# 2. Alpha Cloud (Rust v2.0)
ALPHA_RUNNING=0
if [ -f "$PID_FILE" ]; then
  OLD_PID=$(cat "$PID_FILE" || true)
  if [ -n "$OLD_PID" ] && kill -0 "$OLD_PID" >/dev/null 2>&1; then
    ALPHA_RUNNING=1
    echo "Alpha Cloud already running (PID $OLD_PID)"
  fi
fi

if [ "$ALPHA_RUNNING" -eq 0 ]; then
  if [ ! -x "$RUST_BIN" ]; then
    echo "ERROR: $RUST_BIN missing or not executable" >&2
    exit 1
  fi
  rotate_log "$LOG_FILE"
  cd "$APP_DIR"
  export CLOUDHUB_CONFIG="$APP_DIR/configs/cloudhub.json"
  export ALPHA_CLOUD_HOME="$APP_DIR"
  setsid nohup "$RUST_BIN" </dev/null >> "$LOG_FILE" 2>&1 &
  echo $! > "$PID_FILE"
  echo "Alpha Cloud (Rust) started (PID $(cat "$PID_FILE"))"
fi

# 3. Cloudflare Quick Tunnel (when cloudflared is installed)
if command -v cloudflared >/dev/null 2>&1; then
  CF_RUNNING=0
  if [ -f "$CF_PID_FILE" ]; then
    CP=$(cat "$CF_PID_FILE" || true)
    if [ -n "$CP" ] && kill -0 "$CP" >/dev/null 2>&1; then
      CF_RUNNING=1
    fi
  fi
  if [ "$CF_RUNNING" -eq 0 ]; then
    : > "$CF_LOG_FILE"
    rm -f "$CF_URL_FILE"
    setsid nohup cloudflared tunnel --url http://127.0.0.1:8090 --protocol http2 --edge-ip-version 4 --no-autoupdate </dev/null >> "$CF_LOG_FILE" 2>&1 &
    echo $! > "$CF_PID_FILE"
    echo "Cloudflared started (PID $(cat "$CF_PID_FILE"))"
  fi
fi

if [ "${1:-}" = "--with-watchdog" ]; then
  setsid nohup bash "$APP_DIR/scripts/watchdog.sh" </dev/null >/dev/null 2>&1 &
fi
