#!/data/data/com.termux/files/usr/bin/bash
export PREFIX=/data/data/com.termux/files/usr
export HOME=/data/data/com.termux/files/home
export PATH="$PREFIX/bin:$PATH"
export LD_LIBRARY_PATH="$PREFIX/lib"

termux-wake-lock >/dev/null 2>&1 || true
sleep 8
bash "$HOME/cloudhub/scripts/start_cloudhub.sh"
nohup bash "$HOME/cloudhub/scripts/watchdog.sh" >/dev/null 2>&1 &
