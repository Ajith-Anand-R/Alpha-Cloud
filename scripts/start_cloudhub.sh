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
CF_TOKEN_FILE="$APP_DIR/secrets/cloudflared.token"
CF_CONFIG_FILE="$HOME/.cloudflared/config.yml"
CONFIG_FILE="$APP_DIR/configs/cloudhub.json"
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

# 3. Cloudflare Named Tunnel (permanent domain; no random quick tunnels)
if command -v cloudflared >/dev/null 2>&1; then
  CF_MODE=""
  if [ -f "$CF_TOKEN_FILE" ] && [ -s "$CF_TOKEN_FILE" ]; then
    CF_MODE="token"
  elif [ -f "$CF_CONFIG_FILE" ]; then
    CF_MODE="config"
  fi

  if [ -n "$CF_MODE" ]; then
    CF_RUNNING=0
    if [ -f "$CF_PID_FILE" ]; then
      CP=$(cat "$CF_PID_FILE" || true)
      if [ -n "$CP" ] && kill -0 "$CP" >/dev/null 2>&1; then
        CF_RUNNING=1
      fi
    fi
    if [ "$CF_RUNNING" -eq 0 ] && pgrep -x cloudflared >/dev/null 2>&1; then
      CF_RUNNING=1
    fi
    if [ "$CF_RUNNING" -eq 0 ]; then
      rotate_log "$CF_LOG_FILE"
      if [ "$CF_MODE" = "token" ]; then
        setsid nohup cloudflared tunnel --protocol http2 --edge-ip-version 4 --no-autoupdate run --token-file "$CF_TOKEN_FILE" </dev/null >> "$CF_LOG_FILE" 2>&1 &
      else
        setsid nohup cloudflared tunnel --config "$CF_CONFIG_FILE" --protocol http2 --edge-ip-version 4 --no-autoupdate run </dev/null >> "$CF_LOG_FILE" 2>&1 &
      fi
      echo $! > "$CF_PID_FILE"
      echo "Cloudflared named tunnel ($CF_MODE) started (PID $(cat "$CF_PID_FILE"))"
    fi
    if [ -f "$CONFIG_FILE" ]; then
      PUBLIC_URL=$(sed -n 's/.*"public_url"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "$CONFIG_FILE" | head -n 1 || true)
      if [ -n "$PUBLIC_URL" ]; then
        echo "$PUBLIC_URL" > "$CF_URL_FILE"
      fi
    fi
  else
    echo "Cloudflared named tunnel not configured (expected $CF_TOKEN_FILE or $CF_CONFIG_FILE); skipping quick tunnel"
  fi
fi

if [ "${1:-}" = "--with-watchdog" ]; then
  setsid nohup bash "$APP_DIR/scripts/watchdog.sh" </dev/null >/dev/null 2>&1 &
fi
