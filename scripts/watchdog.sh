#!/data/data/com.termux/files/usr/bin/bash
export PREFIX=/data/data/com.termux/files/usr
export HOME=/data/data/com.termux/files/home
export PATH="$PREFIX/bin:$PATH"
export LD_LIBRARY_PATH="$PREFIX/lib"

APP_DIR="$HOME/cloudhub"
DATA_DIR="$APP_DIR/data"
LOG_FILE="$APP_DIR/logs/watchdog.log"
APP_LOG="$APP_DIR/logs/cloudhub.log"
CF_LOG="$APP_DIR/logs/cloudflared.log"
CF_PID="$DATA_DIR/cloudflared.pid"
CF_URL="$DATA_DIR/cloudflare_url.txt"
LOCK_FILE="$DATA_DIR/watchdog.pid"

mkdir -p "$APP_DIR/logs" "$DATA_DIR"

if [ -f "$LOCK_FILE" ] && kill -0 "$(cat "$LOCK_FILE" 2>/dev/null)" >/dev/null 2>&1; then
  exit 0
fi
echo $$ > "$LOCK_FILE"

rotate_if_large() {
  local f="$1"
  local max_b="$2"
  if [ -f "$f" ]; then
    local sz
    sz=$(wc -c < "$f" 2>/dev/null || echo 0)
    if [ "$sz" -gt "$max_b" ]; then
      cp -f "$f" "${f}.1" 2>/dev/null || true
      : > "$f"
    fi
  fi
}

while true; do
  termux-wake-lock >/dev/null 2>&1 || true

  if ! pgrep -x sshd >/dev/null 2>&1; then
    echo "$(date -Iseconds) [WARN] sshd down; restarting" >> "$LOG_FILE"
    sshd >> "$LOG_FILE" 2>&1 || true
  fi

  if ! curl -fsS --max-time 3 http://127.0.0.1:8090/api/health >/dev/null 2>&1; then
    echo "$(date -Iseconds) [WARN] alpha-cloud healthcheck failed; restarting" >> "$LOG_FILE"
    rm -f "$DATA_DIR/cloudhub.pid"
    bash "$APP_DIR/scripts/start_cloudhub.sh" >> "$LOG_FILE" 2>&1 || true
  fi

  if command -v cloudflared >/dev/null 2>&1; then
    if ! pgrep -x cloudflared >/dev/null 2>&1; then
      echo "$(date -Iseconds) [WARN] cloudflared down; restarting" >> "$LOG_FILE"
      rm -f "$CF_PID"
      bash "$APP_DIR/scripts/start_cloudhub.sh" >> "$LOG_FILE" 2>&1 || true
    elif [ -f "$CF_LOG" ]; then
      URL=$(grep -oE 'https://[a-zA-Z0-9-]+\.trycloudflare\.com' "$CF_LOG" | head -n 1 || true)
      if [ -n "$URL" ]; then
        echo "$URL" > "$CF_URL"
      fi
    fi
  fi

  if ! ifconfig 2>/dev/null | grep -q '^tun0:'; then
    echo "$(date -Iseconds) [WARN] tailscale tun0 down" >> "$LOG_FILE"
  fi

  rotate_if_large "$APP_LOG" 5242880
  rotate_if_large "$CF_LOG" 5242880
  rotate_if_large "$LOG_FILE" 2097152

  sleep 30
done
