#!/usr/bin/env bash
set -u
HERE="$(cd "$(dirname "$0")" && pwd)"
DEMO="$(cd "$HERE/.." && pwd)"
LOG="$DEMO/logs"
PORT="${MONITOR_PORT:-8500}"
PIDFILE="$LOG/monitor.pid"
mkdir -p "$LOG"
if [ -f "$PIDFILE" ] && kill -0 "$(cat "$PIDFILE" 2>/dev/null)" 2>/dev/null; then
  echo "[monitor] already running: pid $(cat "$PIDFILE")  http://127.0.0.1:$PORT/"
  exit 0
fi
nohup python3 "$HERE/server.py" --host 0.0.0.0 --port "$PORT" >> "$LOG/monitor.log" 2>&1 < /dev/null &
echo $! > "$PIDFILE"
for i in $(seq 1 20); do
  if curl -sf --max-time 1 "http://127.0.0.1:$PORT/api/status" > /dev/null 2>&1; then
    echo "[monitor] started: http://<this-host-IP>:$PORT/   (pid $(cat "$PIDFILE"), log $LOG/monitor.log)"
    exit 0
  fi
  sleep 0.3
done
echo "[monitor] start failed, see $LOG/monitor.log"
exit 1
