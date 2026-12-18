#!/usr/bin/env bash
set -u
: "${PYTHONUTF8:=1}"; export PYTHONUTF8
: "${PYTHONIOENCODING:=utf-8}"; export PYTHONIOENCODING

HERE="$(cd "$(dirname "$0")" && pwd)"
DEMO="$HERE"
CHAIN="$DEMO/chain"
LOG="$DEMO/logs"
PY="${PYTHON:-python3}"
_zk_bin_for() { echo "$DEMO/zkp/bin/zk_binius.$1"; }
ZK_BIN="$(_zk_bin_for "${ZK_HASH_VARIANT:-blake3}")"
BACKEND="${DEMO_ZKP_BACKEND:-binius64}"
TEE_BACKEND="http"
X_ENGINE_SPEC="${DEMO_X_ENGINE:-python}"
FABRIC_X_BIN="${DEMO_FABRIC_X_BIN:-$DEMO/fabric/bin/xchain}"

x_engine_of() {
  local n="$1" item k v def="python"
  for item in $(echo "${X_ENGINE_SPEC}" | tr ',' ' '); do
    case "$item" in *=*) ;; *) def="$item" ;; esac
  done
  for item in $(echo "${X_ENGINE_SPEC}" | tr ',' ' '); do
    case "$item" in
      *=*) k="${item%%=*}"; v="${item#*=}"
           [ "$k" = "$n" ] && { echo "$v"; return 0; } ;;
    esac
  done
  echo "$def"
}

x_engine_any_fabric() {
  local n
  for n in x1 x2 x3; do
    [ "$(x_engine_of "$n")" = "fabric" ] && return 0
  done
  return 1
}
PROOF_MODE="${DEMO_PROOF_MODE:-zk}"
ZK_PROFILE_NAME="${DEMO_ZK_PROFILE:-demo}"
ZK_CHAINS_ARG="${DEMO_ZK_CHAINS:-}"
CMD=""
CHECK_ARGS=""
_need_val=""
HASH_ARG=""
for a in "$@"; do
  if [ -n "$_need_val" ]; then
    case "$_need_val" in
      profile) ZK_PROFILE_NAME="$a" ;;
      chains)  ZK_CHAINS_ARG="$a" ;;
      hash)    HASH_ARG="$a" ;;
    esac
    _need_val=""
    continue
  fi
  case "$a" in
    start|stop|status|reset|check) CMD="$a" ;;
    python|py)         X_ENGINE_SPEC="python" ;;
    fabric|go|fabric-x) X_ENGINE_SPEC="fabric" ;;
    x1=*|x2=*|x3=*)    X_ENGINE_SPEC="$a" ;;
    both)              PROOF_MODE="both" ;;
    zk|zkp)            PROOF_MODE="zk" ;;
    tee|tee-only)      PROOF_MODE="tee" ;;
    demo|prod)         ZK_PROFILE_NAME="$a" ;;
    --demo)            ZK_PROFILE_NAME="demo" ;;
    --prod)            ZK_PROFILE_NAME="prod" ;;
    --profile)         _need_val="profile" ;;
    --chains)          _need_val="chains" ;;
    --hash)            _need_val="hash" ;;
    --profile=*)       ZK_PROFILE_NAME="${a#*=}" ;;
    --chains=*)        ZK_CHAINS_ARG="${a#*=}" ;;
    --hash=*)          HASH_ARG="${a#*=}" ;;
    --quiet|-q)        CHECK_ARGS="--quiet" ;;
    *) echo "unknown argument: $a (usage: run.sh {start|stop|status|reset|check} [zk|tee] [python|fabric|x1=fabric,x2=python] [--profile demo|prod] [--chains N] [--hash blake3|sha256|sha3|sha3-384|sha3-512])"; exit 2 ;;
  esac
done

_validate_engine_spec() {
  local item k v
  for item in $(echo "$X_ENGINE_SPEC" | tr ',' ' '); do
    case "$item" in
      *=*) k="${item%%=*}"; v="${item#*=}"
           case "$k" in
             x1|x2|x3) ;;
             *) echo "[run] invalid engine spec: '$item' (keys must be x1/x2/x3)"; exit 2 ;;
           esac ;;
      *)   v="$item" ;;
    esac
    case "$v" in
      python|fabric) ;;
      *) echo "[run] invalid engine value: '$v' (only python | fabric; current spec=$X_ENGINE_SPEC)"
         echo "      e.g. DEMO_X_ENGINE=fabric  or  bash run.sh start tee x1=fabric,x2=python"
         exit 2 ;;
    esac
  done
}
_validate_engine_spec

ZK_PROFILE_NAME="$(echo "$ZK_PROFILE_NAME" | tr 'A-Z' 'a-z')"
case "$ZK_PROFILE_NAME" in
  demo) : "${ZK_CHAINS_ARG:=254}" ;;
  prod) : "${ZK_CHAINS_ARG:=254}" ;;
  *) echo "[run] invalid circuit profile: $ZK_PROFILE_NAME (expected demo|prod)"; exit 2 ;;
esac
if [ "$ZK_PROFILE_NAME" = "prod" ] && [ -z "${ZK_DEPTHS:-}" ]; then
  ZK_DEPTHS="62,64,16,12,32"
fi
[ -n "${ZK_DEPTHS:-}" ] && export ZK_DEPTHS
case "$ZK_CHAINS_ARG" in
  ''|*[!0-9]*) echo "[run] --chains must be a positive integer (current: $ZK_CHAINS_ARG)"; exit 2 ;;
esac
if [ "$ZK_CHAINS_ARG" -lt 1 ] || [ "$ZK_CHAINS_ARG" -gt 254 ]; then
  echo "[run] --chains out of range: $ZK_CHAINS_ARG (1..254; tag takes 8 bits + 1 authorization partition)"; exit 2
fi
export ZK_PROFILE="$ZK_PROFILE_NAME" ZK_SRC_CHAINS="$ZK_CHAINS_ARG"

ZK_CHUNK="${DEMO_ZK_CHUNK:-dynamic}"
ZK_MEM_MB="${DEMO_ZK_MEM_MB:-4096}"
export ZK_CHUNK ZK_MEM_MB

if [ "${DEMO_ZK_WCHECK:-0}" = "1" ]; then
  unset ZK_SKIP_WCHECK
  echo "[run] witness self-check: ON (DEMO_ZK_WCHECK=1, prove ~30% slower)"
else
  export ZK_SKIP_WCHECK=1
fi

TEE_ON=1; ZK_ON=1
[ "$PROOF_MODE" = "zk" ] && TEE_ON=0
[ "$PROOF_MODE" = "tee" ] && ZK_ON=0
case "$PROOF_MODE" in
  both|zk|tee) ;;
  *) echo "[run] invalid DEMO_PROOF_MODE: $PROOF_MODE (expected zk or tee)"; exit 2 ;;
esac

MODE_MARK="$DEMO/data/.proof_mode"

_check_mode_mark() {
  mkdir -p "$DEMO/data"
  if [ -f "$MODE_MARK" ]; then
    local old
    old=$(cat "$MODE_MARK" 2>/dev/null | tr -d '[:space:]')
    if [ -n "$old" ] && [ "$old" != "$PROOF_MODE" ]; then
      echo "[run] !! this data/ was created under the $old mode, but startup is for $PROOF_MODE."
      echo "      zk and tee blocks are not interchangeable (one has no proof, the other no multisig); data does not cross modes:"
      echo "        - tee -> zk/both: y cannot rebuild accumulators from proofs => next block reports UTXO root discontinuity"
      echo "        - zk/both -> tee: the enclave is out of sync from genesis => point 0b discontinuous, it keeps refusing to sign"
      echo "      => switching modes requires clearing data: bash run.sh reset   then start again."
      exit 7
    fi
  fi
  printf '%s' "$PROOF_MODE" > "$MODE_MARK"
}

HASH_MARK="$DEMO/data/.hash_variant"

_read_hash_variant() {
  "$PY" - "$DEMO/config.zkp.json" <<'PYEOF'
import json, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
sys.stdout.write(str(d.get("hash") or "blake3").strip().lower())
PYEOF
}

_apply_hash_arg() {
  [ -z "$HASH_ARG" ] && return 0
  case "$HASH_ARG" in
    blake3|sha256|sha3|sha3-384|sha3-512) ;;
    *) echo "[run] !! --hash $HASH_ARG invalid; expected blake3|sha256|sha3|sha3-384|sha3-512"; exit 2 ;;
  esac
  "$PY" - "$DEMO/config.zkp.json" "$HASH_ARG" <<'PYEOF'
import json, sys
p, v = sys.argv[1], sys.argv[2]
d = json.load(open(p, encoding="utf-8"))
d["hash"] = v
with open(p, "w", encoding="utf-8", newline="\n") as f:
    json.dump(d, f, ensure_ascii=False, indent=2); f.write("\n")
PYEOF
  echo "[run] --hash $HASH_ARG: wrote config.zkp.json.hash (run reset before start to switch ledger)"
}
_apply_hash_arg

_apply_hash_variant() {
  local v width src srcpin old
  v=$(_read_hash_variant) || { echo "[run] !! cannot read config.zkp.json.hash"; exit 2; }
  case "$v" in
    blake3)     width=256; bin="zk_binius.blake3" ;;
    sha256)     width=256; bin="zk_binius.sha256" ;;
    sha3)       width=256; bin="zk_binius.sha3" ;;
    sha3-384)   width=384; bin="zk_binius.sha3-384" ;;
    sha3-512)   width=512; bin="zk_binius.sha3-512" ;;
    *) echo "[run] !! config.zkp.json.hash=$v ; expected blake3|sha256|sha3|sha3-384|sha3-512"; exit 2 ;;
  esac
  HASH_VARIANT="$v"
  HASH_WIDTH="$width"
  export HASH_WIDTH
  export POC_HASH="$v"
  src="$DEMO/zkp/bin/$bin"
  srcpin="$DEMO/zkp/bin/$bin.pin"
  [ -f "$src" ] && chmod +x "$src"
  if [ ! -x "$src" ] || [ ! -f "$srcpin" ]; then
    echo "[run] !! missing prebuilt binary/pin for hash=$v: $src"
    echo "      rebuild all five variants: bash zkp/build.sh all"
    exit 4
  fi
  ZK_BIN="$src"
  export ZK_BIN
  export POC_ZK_BIN="$src"
  if [ -z "${DEMO_FABRIC_X_BIN:-}" ]; then
    case "$width" in
      384) FABRIC_X_BIN="$DEMO/fabric/bin/xchain.384" ;;
      512) FABRIC_X_BIN="$DEMO/fabric/bin/xchain.512" ;;
      *)   FABRIC_X_BIN="$DEMO/fabric/bin/xchain.256" ;;
    esac
    if [ ! -x "$FABRIC_X_BIN" ] && [ "$width" = "256" ] && [ -x "$DEMO/fabric/bin/xchain" ]; then
      FABRIC_X_BIN="$DEMO/fabric/bin/xchain"
    fi
  fi
  export ZK_EXE="$src"
  mkdir -p "$DEMO/data"
  if [ -f "$HASH_MARK" ]; then
    old=$(cat "$HASH_MARK" 2>/dev/null | tr -d '[:space:]')
    if [ -n "$old" ] && [ "$old" != "$v" ]; then
      echo "[run] !! this data/ was created under hash=$old, but config.zkp.json.hash=$v."
      echo "      a ledger cannot cross hash variants (txids/roots were computed with the old hash):"
      echo "      => switching hash requires clearing data: bash run.sh reset   then start again."
      exit 7
    fi
  else
    (cd "$CHAIN" && DEMO_PROOF_MODE="$PROOF_MODE" DEMO_TEE_BACKEND="$TEE_BACKEND" "$PY" init_anchors.py) || exit 6
  fi
  printf '%s' "$v" > "$HASH_MARK"
  echo "[run] hash=$v (${width}-bit binary in use: $(basename "$src"), POC_HASH/POC_ZK_BIN exported, anchors aligned)"
}

pid_by_port() {
  local pid
  pid=$(ss -lntp 2>/dev/null | awk -v p=":$1" '$4 ~ p {print $NF}' \
        | sed -n 's/.*pid=\([0-9]*\).*/\1/p' | head -1)
  [ -n "${pid:-}" ] || return 1
  echo "$pid"
}

NODE_PROC_RE='(^|[ /])(x_node|y_node|demo_crosschain|serve_all)\.py|(^|[ /])(xchain(\.[0-9]+)?|xhttp)( |$)'

our_chain_pid() {
  local port="$1" pid cmd cwd
  pid=$(pid_by_port "$port") || return 1
  cmd=$(tr '\0' ' ' < "/proc/$pid/cmdline" 2>/dev/null) || return 1
  echo "$cmd" | grep -qE "$NODE_PROC_RE" || return 1
  cwd=$(readlink "/proc/$pid/cwd" 2>/dev/null)
  cwd="${cwd% (deleted)}"
  [ "$cwd" = "$CHAIN" ] && { echo "$pid"; return 0; }
  echo "$cmd" | grep -qF "$CHAIN/" && { echo "$pid"; return 0; }
  echo "$cmd" | grep -qF "$DEMO/config." && { echo "$pid"; return 0; }
  return 1
}

force_chain_pid() {
  local port="$1" pid cmd dc
  pid=$(pid_by_port "$port") || return 1
  cmd=$(tr '\0' ' ' < "/proc/$pid/cmdline" 2>/dev/null) || return 1
  echo "$cmd" | grep -qE "$NODE_PROC_RE" || return 1
  dc=$(tr '\0' '\n' < "/proc/$pid/environ" 2>/dev/null \
       | sed -n 's/^DEMO_CONFIG=//p' | head -1)
  case "${dc:-}" in
    "$DEMO"/*) echo "$pid"; return 0 ;;
  esac
  echo "$cmd" | grep -qF -- "-config $DEMO/config." && { echo "$pid"; return 0; }
  return 1
}

foreign_chain_pid() {
  local port="$1" pid cmd
  pid=$(pid_by_port "$port") || return 1
  cmd=$(tr '\0' ' ' < "/proc/$pid/cmdline" 2>/dev/null) || return 1
  echo "$cmd" | grep -qE "$NODE_PROC_RE" || return 1
  echo "$pid"
}

rotatelog() {
  local f="$1" max=5242880 sz
  [ -f "$f" ] || return 0
  sz=$(stat -c%s "$f" 2>/dev/null || echo 0)
  [ "$sz" -gt "$max" ] || return 0
  for i in 3 2 1; do
    [ -f "$f.$i" ] && mv -f "$f.$i" "$f.$((i+1))"
  done
  mv -f "$f" "$f.1"
  echo "[run] log rotation: $f (${sz} bytes)"
}

_vk_gate() {
  local info cid
  local _cfg="${DEMO_CONFIG:-$DEMO/config.x1.json}"
  info=$( cd "$CHAIN" && DEMO_CONFIG="$_cfg" "$PY" - <<'PYEOF'
import zkcore.zkp as z, zkcore.step_xaddr as S
print(z.CIRCUIT_ID,
      f"{S.KDEPTH}/{S.DEPTH}/{S.TXDEPTH}/{S.YDEPTH}/{S.TREE_Y_DEPTH}",
      len(S.SRC_CHAINS), S.src_tag_bits(), S.KDEPTH - S.src_tag_bits())
PYEOF
) || { echo "[run] !! cannot compute circuit_id (DEMO_CONFIG=$_cfg)"; \
              echo "      if the error above is a salt/pubkey mismatch, then node.salt and y.addr / genesis_bal_commit across configs are not from the same set;"; \
              echo "      run bash run.sh stop && cd chain && python3 init_anchors.py to realign the anchors."; exit 5; }
  cid=$(echo "$info" | awk '{print $1}')
  local depths chains kbits xdepth
  depths=$(echo "$info" | awk '{print $2}')
  chains=$(echo "$info" | awk '{print $3}')
  kbits=$(echo "$info" | awk '{print $4}')
  xdepth=$(echo "$info" | awk '{print $5}')
  echo "[run] circuit profile: $ZK_PROFILE_NAME (depths $depths, $chains source chains => tag ${kbits} bits => xout 2^$xdepth)"
  echo "[run]            circuit_id=$cid"
  echo "[run]            no pp/vk files (circuit = binary + parameters, deterministically rebuilt from circuit_id)"
}

_mode_of_running() {
  local p pid m
  for p in 8400 8401 8402 8403; do
    pid=$(our_chain_pid "$p") || continue
    m=$(tr '\0' '\n' < "/proc/$pid/environ" 2>/dev/null \
        | sed -n 's/^DEMO_PROOF_MODE=//p' | head -1)
    [ -n "$m" ] && { echo "$m"; return 0; }
  done
  return 1
}

_profile_of_running() {
  local p pid prof chains
  for p in 8401 8402 8403 8400; do
    pid=$(our_chain_pid "$p") || continue
    prof=$(tr '\0' '\n' < "/proc/$pid/environ" 2>/dev/null \
           | sed -n 's/^ZK_PROFILE=//p' | head -1)
    chains=$(tr '\0' '\n' < "/proc/$pid/environ" 2>/dev/null \
             | sed -n 's/^ZK_SRC_CHAINS=//p' | head -1)
    echo "${prof:-?}/${chains:-?}"
    return 0
  done
  return 1
}

start() {
  if [ -n "${POC_ALLOW_NOPROOF:-}" ] || [ -n "${POC_ALLOW_SIM:-}" ]; then
    echo "[run] x test-only switches still set in the start environment: POC_ALLOW_NOPROOF=${POC_ALLOW_NOPROOF:-} POC_ALLOW_SIM=${POC_ALLOW_SIM:-}"
    echo "      These two switches are only allowed in test scripts (running chain/*.py directly); unset them before a production start."
    echo "      Reason: check.py only looks at config.*.json, while these variables can silently downgrade the mode and the self-check would not notice."
    exit 9
  fi
  mkdir -p "$LOG"
  _check_mode_mark
  local _busy="" _p _pid
  for _p in 8400 8401 8402 8403; do
    if _pid=$(our_chain_pid "$_p"); then
      _busy="$_busy :$_p(pid=$_pid)"
    fi
  done
  if [ -n "$_busy" ]; then
    echo "[run] an instance of this directory is already running (chain ports taken by this demo): $_busy"
    echo "      run first: bash run.sh stop   (or stop those processes)"
    exit 3
  fi
  local _miss=""
  "$PY" -c "import coincurve" 2>/dev/null || _miss="$_miss coincurve"
  "$PY" -c "import blspy" 2>/dev/null     || _miss="$_miss blspy"
  "$PY" -c "import blake3" 2>/dev/null    || _miss="$_miss blake3"
  if [ -n "$_miss" ]; then
    echo "[run] missing Python dependencies: $_miss"
    echo "      install: $PY -m pip install --break-system-packages -r $DEMO/requirements.txt"
    echo "      (an offline host needs pre-downloaded wheels: $PY -m pip download -r ... -d wheels/)"
    exit 5
  fi
  _apply_hash_variant
  local miss="" _n
  for _n in y x1 x2 x3; do
    python3 -c "import json,sys;d=json.load(open('$DEMO/config.$_n.json'));sys.exit(0 if str(d.get('node',{}).get('salt') or '') else 1)" 2>/dev/null || miss="$miss $_n"
  done
  if [ -n "$miss" ]; then
    echo "[run] config.node.salt is missing: $miss -> generating the salt and realigning config anchors"
    (cd "$CHAIN" && DEMO_PROOF_MODE="$PROOF_MODE" DEMO_TEE_BACKEND="$TEE_BACKEND" "$PY" init_anchors.py) || exit 6
  fi
  local _want=""
  for _n in y x1 x2 x3; do
    _d="$DEMO/data/$_n"
    [ -d "$_d" ] || continue
    case "$_n" in
      y*) _want="python-json" ;;
      *)  if [ "$(x_engine_of "$_n")" = "fabric" ]; then _want="go-keydb"; else _want="python-json"; fi ;;
    esac
    _f=""
    [ -f "$_d/FORMAT" ] && _f=$(tr -d '[:space:]' < "$_d/FORMAT")
    if [ -z "$_f" ] && [ -f "$_d/header/0.json" ]; then _f="python-json"; fi
    case "$_f" in go-leveldb) _f="go-keydb" ;; esac
    if [ -z "$_f" ]; then
      echo "$_want" > "$_d/FORMAT"
      continue
    fi
    if [ "$_f" != "$_want" ]; then
      echo "[run] !! data/$_n was written by **$_f**, incompatible with this node engine ($(x_engine_of "$_n") => $_want)"
      echo "      switching engines requires clearing data: bash run.sh reset   then bash run.sh start ... $X_ENGINE_SPEC"
      echo "      (y/ZK/TEE do not follow the engine; their ledgers are rebuilt together)"
      exit 10
    fi
  done

  if [ -f "$CHAIN/params_fp.py" ]; then
    if "$PY" "$CHAIN/params_fp.py" --check >/tmp/params_fp.log 2>&1; then
      grep 'global fingerprint' /tmp/params_fp.log | tail -1
    else
      echo "[run] !! parameter fingerprint does not match the baseline; refusing to start:"
      sed 's/^/      /' /tmp/params_fp.log
      echo "      after confirming the change is intended: python3 $CHAIN/params_fp.py --write"
      exit 9
    fi
  fi

  if [ -f "$DEMO/check.py" ]; then
    local _chk
    if _chk=$(DEMO_PROOF_MODE="$PROOF_MODE" "$PY" "$DEMO/check.py" --quiet); then
      echo "[run] ${_chk:-project self-check passed}"
    else
      [ -n "${_chk:-}" ] && printf '%s\n' "$_chk" | sed 's/^/      /'
      echo "[run] !! project self-check failed (pubkeys/mode/ports/circuit shape inconsistent, or salt/hash-derived values do not match)"
      echo "      details: $PY $DEMO/check.py"
      echo "      - wrong pubkey/registry => realign from the source (tee/keygen.py, chain/init_anchors.py)"
      echo "      - POC_HASH changed => derived values are stale, rerun: cd $CHAIN && $PY init_anchors.py"
      exit 8
    fi
  else
    echo "[run] WARN check.py not found, **skipping** the project self-check (only it can catch deployment-level issues:"
    echo "      a wrong y pubkey, a misaligned TEE registry, genesis_bal_commit computed with the wrong hash variant)"
  fi
  if [ "$ZK_ON" = "1" ]; then
    _vk_gate strict
  else
    echo "[run] mode tee: skipping vk check (this mode produces no proofs and verifies none)"
  fi
  if [ "$TEE_ON" = "1" ]; then
    local miss=""
    for m in t1 t2 t3 t4; do
      [ -f "$DEMO/tee/data/tee_sealed/$m.bin" ] || miss="$miss $m"
    done
    if [ -n "$miss" ]; then
      echo "[run] missing sealed private keys: $miss"
      echo "      run keygen once: cd $DEMO && python3 tee/keygen.py   (clear data/ after changing keys)"
      exit 4
    fi
  fi
  local busy="" p
  local ports="8400 8401 8402 8403"
  if [ "$TEE_ON" = "1" ]; then
    ports="$ports 9401 9402 9403 9404"
  fi
  for p in $ports; do
    if (exec 3<>/dev/tcp/127.0.0.1/"$p") 2>/dev/null; then
      exec 3<&- 3>&-
      busy="$busy $p"
    fi
  done
  if [ -n "$busy" ]; then
    echo "[run] port already in use: $busy"
    echo "      an instance already running? run first: bash run.sh stop [zk|tee] (or stop the processes holding these ports)"
    exit 3
  fi
  if [ "$ZK_ON" = "1" ]; then
    echo "[run] 1/3 proof backend: invoking the zk_binius CLI directly (no daemon, no listening port)"
    if [ ! -x "$ZK_BIN" ]; then
      echo "[run] !! missing zk_binius binary: $ZK_BIN (zk/both cannot prove without it; run zkp/build.sh first)"
      exit 4
    fi
  else
    echo "[run] 1/3 mode tee: zk_binius is not invoked (x only computes public inputs, no SNARK)"
  fi
  if x_engine_any_fabric; then
    [ -f "$FABRIC_X_BIN" ] && chmod +x "$FABRIC_X_BIN"
    local _want="${HASH_WIDTH:-256}" _got=""
    if [ ! -x "$FABRIC_X_BIN" ]; then
      echo "[run] !! missing x-node binary for the fabric engine: $FABRIC_X_BIN"
      echo "      hash=$HASH_VARIANT needs the ${_want}-bit build; binaries present:"
      ls -1 "$DEMO"/fabric/bin/xchain* 2>/dev/null | sed 's/^/        /' || echo "        (none)"
      echo "      build all widths: bash $DEMO/fabric/build.sh"
      echo "      or point at one explicitly: DEMO_FABRIC_X_BIN=/path/to/xchain bash run.sh start ..."
      exit 5
    fi
    _got=$("$FABRIC_X_BIN" -hashwidth 2>/dev/null | tr -d '[:space:]')
    if [ -n "$_got" ] && [ "$_got" != "$_want" ]; then
      echo "[run] !! fabric x-node binary $FABRIC_X_BIN is a ${_got}-bit build, but hash=$HASH_VARIANT needs ${_want}-bit"
      echo "      rebuild: (cd $DEMO/fabric/src && go build -tags width${_want} -o ../bin/xchain.${_want} ./cmd/xchain)"
      exit 5
    fi
    echo "[run] fabric x-node: $FABRIC_X_BIN (${_got:-unknown}-bit, hash=$HASH_VARIANT)"
  fi
  if [ "$TEE_ON" = "0" ]; then
    echo "[run] 2/3 mode zk: tee units are not started"
  else
    echo "[run] 2/3 starting tee units (4 enclaves: t1..t4)"
    (cd "$DEMO" && bash tee/start.sh) || exit $?
  fi
  echo "[run] 3/3 starting chain processes (x engine: x1=$(x_engine_of x1) x2=$(x_engine_of x2) x3=$(x_engine_of x3), mode=$PROOF_MODE, zk_profile=$ZK_PROFILE_NAME, chains=$ZK_CHAINS_ARG, tee=$TEE_BACKEND, zkp=$BACKEND, proof backend=direct CLI)"
  echo "[run]     chunking: chunk=$ZK_CHUNK (memory budget ${ZK_MEM_MB}MB, auto only); measured per-chunk peak: BLAKE3 64 steps ~3.9GB / SHA-256 16 steps ~3.7GB / SHA3 16 steps ~2.4GB (128-bit security); >=8GB RAM recommended"
  for n in y x1 x2 x3; do
    rotatelog "$LOG/$n.log"
    if [ "$n" != "y" ] && [ "$(x_engine_of "$n")" = "fabric" ]; then
      (cd "$DEMO" && export POC_HASH="${POC_HASH:-blake3}"; \
          setsid --fork "$FABRIC_X_BIN" -config "$DEMO/config.$n.json" >> "$LOG/$n.log" 2>&1 < /dev/null &)
      echo "  $n (fabric/xchain) started"
      continue
    fi
    case "$n" in y*) script="y_node.py" ;; *) script="x_node.py" ;; esac
    (cd "$CHAIN" && export DEMO_PROFILE= DEMO_PROOF_MODE="$PROOF_MODE" DEMO_ZKP_BACKEND="$BACKEND" DEMO_TEE_BACKEND="$TEE_BACKEND" \
        ZK_PROFILE="$ZK_PROFILE_NAME" ZK_SRC_CHAINS="$ZK_CHAINS_ARG" \
        DEMO_CONFIG="$DEMO/config.$n.json"; \
        setsid --fork "$PY" -u "$script" >> "$LOG/$n.log" 2>&1 < /dev/null &)
    echo "  $n ($script) started"
  done
  if [ -d "$DEMO/data" ]; then
    printf 'x1=%s,x2=%s,x3=%s\n' "$(x_engine_of x1)" "$(x_engine_of x2)" \
      "$(x_engine_of x3)" > "$DEMO/data/.xengine" 2>/dev/null || true
  fi
  local pairs="" n p kv left deadline
  for n in y x1 x2 x3; do
    p=$("$PY" -c "import json;print(json.load(open('$DEMO/config.$n.json'))['node']['port'])")
    pairs="$pairs $n:$p"
  done
  deadline=$(( $(date +%s) + 90 ))
  while :; do
    left=0
    for kv in $pairs; do
      p=${kv#*:}
      curl -fsS -o /dev/null --max-time 1 "http://127.0.0.1:$p/healthz" || left=1
    done
    [ "$left" = "0" ] && break
    [ "$(date +%s)" -ge "$deadline" ] && break
    sleep 0.5
  done
  local bad=0
  for kv in $pairs; do
    n=${kv%%:*}; p=${kv#*:}
    _h=$("$PY" -c "import json,urllib.request as u;d=json.load(u.urlopen('http://127.0.0.1:$p/healthz',timeout=2));print(('OK' if d.get('ok') else 'BAD')+'|'+','.join(d.get('reasons') or []))" 2>/dev/null)
    case "${_h%%|*}" in
      OK)  echo "  :$p ($n) -> online" ;;
      BAD) echo "  :$p ($n) -> reachable but UNHEALTHY: ${_h#*|} (see $LOG/$n.log)"; bad=1 ;;
      *)   echo "  :$p ($n) -> not ready (see $LOG/$n.log)"; bad=1 ;;
    esac
  done
  return $bad
}

tee_running() {
  local p
  for p in 9401 9402 9403 9404; do
    if (exec 3<>/dev/tcp/127.0.0.1/"$p") 2>/dev/null; then
      exec 3<&- 3>&-
      return 0
    fi
  done
  pgrep -f "$DEMO/tee/run.py" >/dev/null 2>&1
}

chains_running() {
  local p
  for p in 8400 8401 8402 8403; do
    if (exec 3<>/dev/tcp/127.0.0.1/"$p") 2>/dev/null; then
      exec 3<&- 3>&-
      return 0
    fi
  done
  return 1
}

detected_mode() {
  chains_running || { echo stopped; return; }
  local _p _ours=0
  for _p in 8400 8401 8402 8403; do
    our_chain_pid "$_p" >/dev/null 2>&1 && { _ours=1; break; }
  done
  if [ "$_ours" = "0" ]; then echo "foreign (ports held by another instance)"; return; fi
  if tee_running; then echo "tee or both (mode taken from the chain process environment)"
  else echo "running (mode taken from the chain process environment)"; fi
}

foreign_ports() {
  local p out=""
  for p in 8400 8401 8402 8403; do
    if pid_by_port "$p" >/dev/null 2>&1; then
      our_chain_pid "$p" >/dev/null 2>&1 || force_chain_pid "$p" >/dev/null 2>&1 \
        || out="$out :$p"
    fi
  done
  echo "$out"
}

stop() {
  echo "[run] stopping chain processes (resolve pids by port; only instances of this directory, including orphans of a replaced directory)"
  local pids="" n p pid skipped="" i alive
  for n in y x1 x2 x3; do
    p=$("$PY" -c "import json;print(json.load(open('$DEMO/config.$n.json'))['node']['port'])" 2>/dev/null)
    [ -n "$p" ] || continue
    if pid=$(our_chain_pid "$p"); then
      kill -TERM "$pid" 2>/dev/null && pids="$pids $pid"
    elif pid=$(force_chain_pid "$p"); then
      echo "[run] WARN forced stop :$p (pid=$pid, cwd not attributable: $(readlink "/proc/$pid/cwd" 2>/dev/null))"
      kill -TERM "$pid" 2>/dev/null && pids="$pids $pid"
    elif pid=$(pid_by_port "$p"); then
      skipped="$skipped :$p(pid=$pid)"
    fi
  done
  if [ -n "$skipped" ]; then
    echo "[run] WARN these ports are held by ANOTHER instance and were left untouched: $skipped"
    echo "      this script never kills blindly by port (fuser -k would stop someone else s stack too)."
    echo "      to stop them, kill manually or use that instance s own run.sh."
  fi
  for i in $(seq 1 20); do
    alive=""
    for pid in $pids; do kill -0 "$pid" 2>/dev/null && alive="$alive $pid"; done
    [ -z "$alive" ] && break
    sleep 0.25
  done
  for pid in $pids; do
    kill -0 "$pid" 2>/dev/null && kill -9 "$pid" 2>/dev/null
  done
  [ -n "$pids" ] && echo "[run] chain processes stopped (pid:$pids)"
  if tee_running; then
    echo "[run] stopping tee units"
    (cd "$DEMO" && bash tee/stop.sh)
  else
    echo "[run] tee units not running, skipping"
  fi
  local i p busy ports2
  ports2="8400 8401 8402 8403 9401 9402 9403 9404"
  busy=""
  for i in $(seq 1 20); do
    busy=""
    for p in $ports2; do
      if (exec 3<>/dev/tcp/127.0.0.1/"$p") 2>/dev/null; then
        exec 3<&- 3>&-
        busy="$busy $p"
      fi
    done
    [ -z "$busy" ] && break
    sleep 0.5
  done
  if [ -n "$busy" ]; then
    echo "[run] WARNING ports still in use after stopping: $busy (possibly processes elsewhere)"
    return 1
  fi
  echo "[run] stopped"
}

_probe() {
  local c
  c=$(curl -s -o /dev/null -w '%{http_code}' --max-time 2 "$1" 2>/dev/null); [ -n "$c" ] || c=000
  [ "$c" = "200" ] && echo "online" || echo "not started (http=$c)"
}

reset_demo() {
  stop
  local _busy="" _p
  for _p in 8400 8401 8402 8403 9401 9402 9403 9404; do
    pid_by_port "$_p" >/dev/null 2>&1 && _busy="$_busy :$_p"
  done
  if [ -n "$_busy" ]; then
    echo "[run] !! reset refused: these ports still have listeners$_busy"
    echo "      stop them first (bash run.sh stop, or kill by pid), then run reset."
    echo "      no data has been modified."
    exit 1
  fi
  echo "[run] clearing chain data (keeping trust_anchor.json) and the enclave verified ledger"
  if ls "$DEMO"/logs/*.log >/dev/null 2>&1; then
    _arc="$DEMO/logs/archive/$(date +%Y%m%d-%H%M%S-%3N)"
    mkdir -p "$_arc" && mv "$DEMO"/logs/*.log "$_arc"/ 2>/dev/null
    ls -1dt "$DEMO"/logs/archive/*/ 2>/dev/null | tail -n +11 | xargs -r rm -rf
    echo "[run] old logs archived to logs/archive/$(basename "$_arc")"
  fi
  find "$DEMO/data" -type f ! -name trust_anchor.json -delete 2>/dev/null
  rm -rf "$DEMO/data/pages" 2>/dev/null
  find "$DEMO/data" -mindepth 1 -type d -empty -delete 2>/dev/null
  rm -rf "$DEMO"/data/*/keydb 2>/dev/null
  rm -f "$DEMO"/tee/data/state_*.sealed "$DEMO"/tee/data/state_*.wal 2>/dev/null
  echo "[run] reset done. Next: bash run.sh start [zk|tee]"
}

status() {
  local _dm
  if _dm=$(_mode_of_running); then
    case "$_dm" in
      both)    _dm="zk+tee (both)" ;;
      tee)     _dm="tee" ;;
      zk)      _dm="zk" ;;
    esac
    echo "  detected mode=$_dm (read from the running processes environment; tee_backend=http)"
  else
    echo "  detected mode=$(detected_mode) (no chain process running: inferred from ports; CLI default=$PROOF_MODE)"
  fi
  local _fp
  _fp=$(foreign_ports)
  if [ -n "$_fp" ]; then
    echo "  WARN these chain ports are held by ANOTHER instance (not this directory; this script will not touch it): $_fp"
  fi
  local _pr
  if _pr=$(_profile_of_running); then
    echo "  circuit profile=${_pr%%/*} (source chains ${_pr##*/}, read from the running processes environment)"
  else
    echo "  circuit profile=- (no chain process running; this run parameter=$ZK_PROFILE_NAME/$ZK_CHAINS_ARG)"
  fi
  local _xe=""
  [ -f "$DEMO/data/.xengine" ] && _xe=$(cat "$DEMO/data/.xengine" 2>/dev/null)
  case "${_xe:-}" in
    "") echo "  x engine=- (no marker in the data directory yet; CLI default=$X_ENGINE_SPEC)" ;;
    *)  echo "  x engine=$_xe (read from the data directory marker: who actually wrote this data)" ;;
  esac
  if tee_running; then
    echo "  tee_backend=enclave (four units t1..t4)"
    for p in 9401 9402 9403 9404; do
      printf "  tee   :%-5s %s\n" "$p" "$(_probe http://127.0.0.1:$p/health)"
    done
  else
    echo "  tee   :9401-9404 - (not running)"
  fi
  local _hv
  _hv=$(_read_hash_variant 2>/dev/null || echo "?")
  local _zs
  if [ -x "$(_zk_bin_for "$_hv")" ]; then
    _zs="direct CLI (binary present: $(basename "$(_zk_bin_for "$_hv")"))"
  else
    _zs="binary missing: zk/tee cannot prove"
  fi
  printf "  zkbin :%-5s %s\n" "—" "$_zs"
  local _hw
  case "$_hv" in sha3-384) _hw=384 ;; *) _hw=256 ;; esac
  printf "  hash  :%-5s %s (%s-bit; edit config.zkp.json.hash + reset + start to switch)\n" "—" "$_hv" "$_hw"
  for n in y x1 x2 x3; do
    p=$("$PY" -c "import json;print(json.load(open('$DEMO/config.$n.json'))['node']['port'])" 2>/dev/null)
    printf "  chain :%-5s %-4s %s\n" "$p" "$n" "$(_probe http://127.0.0.1:$p/state)"
  done
}

case "${CMD:-status}" in
  start)  start ;;
  stop)   stop ;;
  reset)  reset_demo ;;
  status) status ;;
  check)
    export POC_HASH="$(_read_hash_variant 2>/dev/null || echo blake3)"
    ZK_BIN="$(_zk_bin_for "$POC_HASH")"
    [ -f "$ZK_BIN" ] && chmod +x "$ZK_BIN"
    "$PY" "$DEMO/check.py" $CHECK_ARGS ;;
  *) echo "usage: bash run.sh {start|stop|status|reset|check} [zk|tee] [python|fabric|x1=fabric,x2=python] [--profile demo|prod] [--chains N]"
     echo "      TEE runtime: all four default to gramine-direct (works on machines without SGX)"
     echo "      real SGX: DEMO_TEE_SGX=t1 (128M, needs /dev/sgx_enclave) /=all (all SGX, not recommended) /=t1,t3 (specific members)"
     exit 2 ;;
esac
