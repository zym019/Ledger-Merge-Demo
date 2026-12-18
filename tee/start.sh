#!/usr/bin/env bash
set -u
HERE="$(cd "$(dirname "$0")" && pwd)"
DEMO_ROOT="$(cd "$HERE/.." && pwd)"
LOG="$DEMO_ROOT/logs"
PY="${PYTHON:-python3}"
export POC_PAGED_STATE="${POC_PAGED_STATE:-1}"
mkdir -p "$LOG" "$HERE/data/tee_sealed"

SGX_SPEC="${DEMO_TEE_SGX:-0}"
case "$SGX_SPEC" in
  0|no|""|direct) SGX_LIST="" ;;
  1|yes|all|sgx)  SGX_LIST="t1 t2 t3 t4" ;;
  *)              SGX_LIST="$(printf '%s' "$SGX_SPEC" | tr ',' ' ')" ;;
esac

if [ -n "$SGX_LIST" ] && [ ! -e /dev/sgx_enclave ]; then
  echo "[tee] !! real SGX requested (DEMO_TEE_SGX=$SGX_SPEC), but this host has no /dev/sgx_enclave"
  echo "       cause: CPU without SGX / BIOS disabled / no SGX kernel driver / not passed through in a VM."
  echo "       use direct: bash tee/start.sh          (default mode, same as DEMO_TEE_SGX=0)"
  echo "       really need SGX: install the driver, then DEMO_TEE_SGX=t1 bash tee/start.sh"
  exit 6
fi

port_of() {
  "$PY" -c "import json;d=json.load(open('$DEMO_ROOT/config.$1.json'));print((d.get('nodes',{}).get('$1') or d.get('node') or {}).get('tee_port'))" 2>/dev/null
}

wait_all_health() {
  local deadline=$(( $(date +%s) + ${1:-120} )) left m p
  while :; do
    left=0
    for m in t1 t2 t3 t4; do
      p=$(port_of "$m")
      [ "$(curl -s -o /dev/null -w '%{http_code}' --max-time 1 "http://127.0.0.1:$p/health")" = "200" ] || left=1
    done
    [ "$left" = "0" ] && return 0
    [ "$(date +%s)" -ge "$deadline" ] && return 1
    sleep 0.5
  done
}

report_health() {
  local bad=0 m p
  for m in t1 t2 t3 t4; do
    p=$(port_of "$m")
    if [ "$(curl -s -o /dev/null -w '%{http_code}' --max-time 2 "http://127.0.0.1:$p/health")" = "200" ]; then
      echo "  :$p -> 200  $(curl -s "http://127.0.0.1:$p/health" | "$PY" -c 'import json,sys; d=json.load(sys.stdin); print(d.get("member"), d.get("runtime"), d.get("share_source"))' 2>/dev/null)"
    else
      echo "!! :$p -> not ready (see $LOG/tee-sgx-$m.log / tee-$m.log)"; bad=1
    fi
  done
  return $bad
}

if [ -n "$SGX_LIST" ]; then
  busy=""
  for m in t1 t2 t3 t4; do
    p=$(port_of "$m")
    if (exec 3<>/dev/tcp/127.0.0.1/"$p") 2>/dev/null; then exec 3<&- 3>&-; busy="$busy :$p"; fi
  done
  if [ -n "$busy" ]; then
    echo "[tee] !! ports already in use: $busy => run bash tee/stop.sh first (the two modes cannot coexist)"
    exit 4
  fi
  echo "[tee] real SGX members: $SGX_LIST (the rest use gramine-direct)"
  bash "$HERE/tee_sgx_all.sh" "$SGX_LIST" || exit $?
  for m in t1 t2 t3 t4; do
    case " $SGX_LIST " in *" $m "*) continue ;; esac
    DEMO_CONFIG="$DEMO_ROOT/config.$m.json" nohup "$PY" "$HERE/run.py" "$m" >> "$LOG/tee-$m.log" 2>&1 < /dev/null &
    echo "  [$m] gramine-direct launcher started (pid=$!)"
  done
  if wait_all_health 120; then
    report_health
    exit $?
  fi
  echo "[tee] !! some member was not ready within 120s"
  report_health
  exit 5
fi

alive=$(pgrep -f "$HERE/run.py" 2>/dev/null | wc -l)
if [ "$alive" = "4" ]; then
  echo "[tee] four launchers already running, skipping start"
  exit 0
fi
if [ "$alive" != "0" ]; then
  echo "[tee] found $alive leftover launcher(s) (expected 0 or 4); run bash tee/stop.sh first"
  exit 4
fi
_busy=""
for m in t1 t2 t3 t4; do
  p=$(port_of "$m")
  if (exec 3<>/dev/tcp/127.0.0.1/"$p") 2>/dev/null; then
    exec 3<&- 3>&-; _busy="$_busy :$p"
  fi
done
if [ -n "$_busy" ]; then
  echo "[tee] !! ports already in use: $_busy (real SGX mode running? the loader bypasses run.py)"
  echo "      direct and sgx share ports and cannot coexist: run bash tee/stop.sh, or use DEMO_TEE_SGX=0"
  exit 4
fi

for m in t1 t2 t3 t4; do
  DEMO_CONFIG="$DEMO_ROOT/config.$m.json" nohup "$PY" "$HERE/run.py" "$m" >> "$LOG/tee-$m.log" 2>&1 < /dev/null &
  echo "started tee-$m ($HERE/run.py $m, config=$DEMO_ROOT/config.$m.json) pid=$!"
done

if wait_all_health 120; then
  report_health
else
  echo "[tee] !! some member was not ready within 120s"
  report_health
  exit 5
fi

alive=$(pgrep -f "$HERE/run.py" | wc -l)
if [ "$alive" = "4" ]; then
  echo "all four host launchers running (pid: $(pgrep -f "$HERE/run.py" | tr '\n' ' '))"
else
  echo "!! host launchers alive=$alive (expected 4) -- check $LOG/tee-*.log"
fi
