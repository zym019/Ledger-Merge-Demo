#!/usr/bin/env bash
set -u
HERE="$(cd "$(dirname "$0")" && pwd)"
DEMO_ROOT="$(cd "$HERE/.." && pwd)"
LOG="$DEMO_ROOT/logs"
PY="${PYTHON:-python3}"
PYDEPS="${DEMO_TEE_PYDEPS:-/usr/local/lib/python3.12/dist-packages}"
export POC_PAGED_STATE="${POC_PAGED_STATE:-1}"
mkdir -p "$LOG"
cd "$HERE"

MEMBERS="${1:-${DEMO_TEE_SGX_MEMBERS:-t1}}"
MEMBERS="$(printf '%s' "$MEMBERS" | tr ',' ' ')"

port_of() {
  "$PY" -c "import json;d=json.load(open('$DEMO_ROOT/config.$1.json'));print((d.get('nodes',{}).get('$1') or d.get('node') or {}).get('tee_port'))" 2>/dev/null
}

up=0; want=0
for m in $MEMBERS; do
  want=$((want+1))
  p=$(port_of "$m")
  [ "$(curl -s -o /dev/null -w '%{http_code}' --max-time 1 "http://127.0.0.1:$p/health")" = "200" ] && up=$((up+1))
done
if [ "$up" = "$want" ] && [ "$want" -gt 0 ]; then
  echo "[tee-sgx] requested members ($MEMBERS) already running, skipping start"
  exit 0
fi
if [ "$up" != "0" ]; then
  echo "[tee-sgx] !! $up/$want of the requested members are already up; run bash tee/stop.sh to clean up first"
  exit 4
fi

command -v gramine-sgx >/dev/null 2>&1 || { echo "[tee-sgx] !! gramine-sgx missing (apt install gramine)"; exit 4; }
[ -f sgx_dev.key ] || gramine-sgx-gen-private-key -f sgx_dev.key

for MEMBER in $MEMBERS; do
  PORT=$(port_of "$MEMBER")
  [ -n "$PORT" ] || { echo "[tee-sgx] !! cannot read tee_port for $MEMBER"; continue; }
  MANIFEST="enclave_tee.$MEMBER.manifest"
  echo "=== [$MEMBER] render + sign + start (port=$PORT) ==="

  PAGES_SRC="$DEMO_ROOT/data/pages/$MEMBER"
  if [ "${POC_PAGED_EXTERNAL:-0}" = "1" ]; then mkdir -p "$PAGES_SRC"; fi

  gramine-manifest \
    -Dlog_level=error \
    -Dmember="$MEMBER" \
    -Ddemo_root="$DEMO_ROOT" \
    -Dpydeps="$PYDEPS" \
    -Dcfg_path="$DEMO_ROOT/config.$MEMBER.json" \
    -Dpaged_state="$POC_PAGED_STATE" \
    -Dpaged_external="${POC_PAGED_EXTERNAL:-0}" \
    -Dpages_src="$PAGES_SRC" \
    -Dtee_runtime="gramine-sgx" \
    -Dtee_profile="${POC_TEE_PROFILE:-0}" \
    -Denclave_size="${DEMO_TEE_ENCLAVE_SIZE:-128M}" \
    -Dmax_threads="${DEMO_TEE_MAX_THREADS:-8}" \
    -Dpal_mem="${DEMO_TEE_PAL_MEM:-64M}" \
    enclave_tee.manifest.template "$MANIFEST" || { echo "render failed: $MEMBER"; continue; }

  gramine-sgx-sign --manifest "$MANIFEST" --key sgx_dev.key \
    --output "$MANIFEST.sgx" >/dev/null 2>&1 || { echo "signing failed: $MEMBER"; continue; }

  SEALED_HEX=$(cat "$DEMO_ROOT/tee/data/tee_sealed/$MEMBER.bin" 2>/dev/null)
  [ -z "$SEALED_HEX" ] && { echo "no sealed private key for $MEMBER"; continue; }

  setsid --fork gramine-sgx "enclave_tee.$MEMBER" \
    "$HERE/enclave_tee.py" "$PORT" "$SEALED_HEX" \
    >> "$LOG/tee-sgx-$MEMBER.log" 2>&1 < /dev/null &
  echo "  [$MEMBER] started"
done

echo "=== health check (up to 120s) ==="
deadline=$(( $(date +%s) + 120 ))
while :; do
  left=0
  for m in $MEMBERS; do
    p=$(port_of "$m")
    [ "$(curl -s -o /dev/null -w '%{http_code}' --max-time 1 "http://127.0.0.1:$p/health")" = "200" ] || left=1
  done
  [ "$left" = "0" ] && break
  [ "$(date +%s)" -ge "$deadline" ] && break
  sleep 0.5
done

bad=0
for m in $MEMBERS; do
  p=$(port_of "$m")
  h=$(curl -s --max-time 3 "http://127.0.0.1:$p/health" 2>/dev/null)
  if [ -n "$h" ]; then
    echo "  :$p -> 200  $(printf '%s' "$h" | "$PY" -c 'import json,sys;d=json.load(sys.stdin);print(d.get("member"), d.get("runtime"), d.get("share_source"), d.get("pubkey","")[:16]+"…")' 2>/dev/null)"
  else
    echo "  :$p -> not ready (see $LOG/tee-sgx-$m.log)"; bad=1
  fi
done
exit $bad
