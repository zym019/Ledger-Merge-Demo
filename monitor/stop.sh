#!/usr/bin/env bash
set -u
HERE="$(cd "$(dirname "$0")" && pwd)"
DEMO="$(cd "$HERE/.." && pwd)"
PIDFILE="$DEMO/logs/monitor.pid"
if [ ! -f "$PIDFILE" ]; then echo "[monitor] not running"; exit 0; fi
pid=$(cat "$PIDFILE" 2>/dev/null || true)
if [ -n "${pid:-}" ] && kill -0 "$pid" 2>/dev/null; then
  kill -TERM "$pid" 2>/dev/null
  sleep 0.4
  kill -9 "$pid" 2>/dev/null
fi
rm -f "$PIDFILE"
echo "[monitor] stopped"
