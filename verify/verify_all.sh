#!/usr/bin/env bash
set -uo pipefail

DEMO_ROOT="${DEMO_ROOT:-$(cd "$(dirname "$0")/.." && pwd)}"
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
GO_URL="${GO_URL:-http://127.0.0.1:8401}"
PY_URL="${PY_URL:-http://127.0.0.1:8402}"
STEP_TIMEOUT="${STEP_TIMEOUT:-300}"

RED=$'\033[31m'; GRN=$'\033[32m'; YEL=$'\033[33m'; DIM=$'\033[2m'; RST=$'\033[0m'
FAILED=(); PASSED=(); SKIPPED=()

say()  { printf '%s\n' "$*"; }
head1() { printf '\n%s\n%s\n' "$*" "${DIM}$(printf '%.0s─' $(seq 1 68))${RST}"; }

preflight() {
  local bad=0
  for pair in "Go:$GO_URL" "Python:$PY_URL"; do
    local who="${pair%%:*}" url="${pair#*:}"
    if ! curl -fsS -m 3 "$url/healthz" >/dev/null 2>&1; then
      say "${RED}✗ $who is offline: $url${RST}"
      bad=1
    fi
  done
  if [ "$bad" = 1 ]; then
    say ""
    say "Bring the stack up first, and **reset first** (the scripts pollute each other's balances):"
    say "  cd $DEMO_ROOT"
    say "  bash run.sh reset && bash run.sh start tee x1=fabric,x2=python,x3=python"
    exit 1
  fi
}

run_one() {
  local name="$1" desc="$2" script="$3" pattern="$4"
  printf '  %-22s %s\n' "$name" "${DIM}$desc${RST}"
  local out rc
  out="$(cd "$HERE" && timeout "$STEP_TIMEOUT" python3 "$script" 2>&1)"
  rc=$?
  local last; last="$(printf '%s' "$out" | tail -1)"
  if [ $rc -eq 0 ] && printf '%s' "$last" | grep -qE "$pattern"; then
    say "  ${GRN}✓${RST} $name"
    PASSED+=("$name")
  else
    say "  ${RED}✗ $name${RST}  (rc=$rc)  $last"
    printf '%s\n' "$out" | tail -12 | sed 's/^/      /'
    FAILED+=("$name")
  fi
}

layer_api() {
  head1 "L1 contract layer — error branch of 32 routes"
  run_one "api_contract"  "error branch of every route: status code + top-level fields" \
          api_contract.py 'consistent 32 /'
  run_one "api_shape"     "success-response shape on the main path (20 cases)" \
          api_success_shape.py 'differences: 0'
  run_one "api_depth"     "implementation depth: stubs / behaviour mismatch" \
          api_depth.py 'stubs 0,'
  run_one "code_matrix"   "error codes cross-checked one by one (39 cases)" \
          code_matrix.py '0 differences'
}

layer_offline() {
  head1 "L2 behaviour layer — offline tickets / offline pool"
  run_one "offline_ticket" "quote → offline sign → redeem → replay protection" \
          offline_ticket.py 'all passed'
  run_one "offline_pool"   "key issuance / top-up / sweep / idempotency" \
          offline_pool.py 'all passed'
  run_one "offline_renew"  "renewal / shape gate / BLS signature negatives" \
          offline_renew.py 'all passed'
}

layer_cross() {
  head1 "L2 behaviour layer — cross-chain, both directions"
  run_one "cross_chain"      "x1 → x2: CCO → import → claim → spend" \
          cross_chain.py 'all passed'
  run_one "cross_chain_back" "x2 → x1: reverse + CCI block onto y" \
          cross_chain_back.py 'all passed'
  run_one "cci_pair"        "CCI pairing in one block + proof onto y" \
          cci_pair_test.py 'recorded by y'
}

layer_semantic() {
  head1 "L3 semantics layer — what must be refused must be refused alike"
  run_one "quote_compat"  "P_pub / ticket number / b_id / σ_B agree at four levels" \
          quote_compat.py 'all passed'
  run_one "semantic_gate" "identity refresh / one coin per address (status codes aligned)" \
          semantic_gate.py 'all passed'
  run_one "auth_gate"     "authorization op / expiry upper bound" \
          auth_gate.py 'all passed'
}

MODE="${1:-all}"
layer_stab() {
  head1 "L4 stability layer — concurrency / restart recovery"
  run_one "stress_race"     "concurrent reads + continuous writes: no fatal" \
          stress_race.py 'concurrency-safe'
  run_one "tee_resign_wal"  "WAL replay must rebuild the idempotent re-sign cache" \
          tee_resign_wal_test.py 'failed 0'
}

case "$MODE" in
  api)     preflight; layer_api ;;
  stab)    preflight; layer_stab ;;
  offline) preflight; layer_offline ;;
  cross)   preflight; layer_cross ;;
  --fast)  preflight; layer_api; layer_offline; layer_semantic; layer_stab
           say ""; say "${YEL}(--fast: skipping the 3 cross-chain cases)${RST}" ;;
  all)     preflight; layer_api; layer_offline; layer_cross; layer_semantic; layer_stab ;;
  *)       say "usage: bash verify_all.sh [all|--fast|api|offline|cross|stab]"; exit 2 ;;
esac

head1 "summary"
say "  ${DIM}(this run: pid $$, $MODE)${RST}"
say "  passed ${#PASSED[@]} items${PASSED[*]:+: ${PASSED[*]}}"
if [ ${#FAILED[@]} -gt 0 ]; then
  say "  ${RED}failed ${#FAILED[@]} items${RST}: ${FAILED[*]}"
  say ""
  say "Troubleshooting order (by hit rate, for this run pid $$):"
  say "  1. forgot to reset ⇒ the previous test drained the balance and the next reports NO_UTXO / a balance mismatch"
  say "  2. Go changed but not restarted ⇒ the old binary is still running (bash \$DEMO/fabric/build.sh, then restart run.sh)"
  say "  3. a real divergence ⇒ locate the layer from the last 12 lines printed above"
  exit 1
fi
say "  ${GRN}all passed ✅${RST}"
say ""
say "  Note: these criteria cover **x-node transaction logic only**."
say "     \"Go produces no ZK proof\" is by design in the fabric tier (it neither proves nor verifies proofs),"
say "      so it is not an \"inconsistency\" — that stage simply does not exist there."
exit 0
