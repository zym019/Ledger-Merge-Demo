#!/usr/bin/env bash
set -u
SELF="$(cd "$(dirname "$0")" && pwd)/$(basename "$0")"
cd "$(dirname "$0")/.." || exit 2

FULL=0; E2E=0
for a in "$@"; do
  case "$a" in
    --full) FULL=1 ;;
    --e2e)  E2E=1 ;;
    -h|--help) sed -n '2,13p' "$SELF"; exit 0 ;;
    *) echo "unknown argument: $a"; exit 2 ;;
  esac
done

OK=(); BAD=()
t0=$(date +%s)

run() {
  local name="$1"; shift
  local t1 t2 dt
  t1=$(date +%s)
  if timeout 300 python3 "$@" > "/tmp/ra_$name.log" 2>&1; then
    t2=$(date +%s); dt=$((t2-t1))
    OK+=("$name")
    printf "  \033[32m✓\033[0m %-26s %3ds\n" "$name" "$dt"
  else
    t2=$(date +%s); dt=$((t2-t1))
    BAD+=("$name")
    printf "  \033[31m✗\033[0m %-26s %3ds   (see /tmp/ra_%s.log)\n" "$name" "$dt" "$name"
  fi
}

echo "== offline cases (in-process, no stack needed) =="
for t in \
  test_snapshot_coverage test_guard_branches \
  test_ui_batch_binding test_ui_api_contract test_register_guard test_transfer_batch stress_invariant test_block_priority test_cco_split \
  test_block_closure test_shape_rules transfer_test \
  test_offline_only test_offline_override test_offline_renew \
  test_offline_addr_rule test_offline_addr_sep test_offline_cfg_bypass test_offline_http \
  test_trust_anchor test_ref_rebuild test_auth_replay test_auth_spv_storage \
  test_identity_sig test_grind_xout test_zk_headchain test_mode_isolation \
  test_paged_external \
  test_tee_independence verify_y zk_binding_test prod_path_test zk_singlelock_test \
  test_cci_claim_selfheal test_submit_backoff test_witness_replay_chain \
  test_wit_amount_failfast y_gap_heal_test
do
  if [ -f "test/$t.py" ]; then run "$t" "test/$t.py"; fi
done
if [ -f test/chip_test.py ]; then run chip_test test/chip_test.py 3; fi
if [ -f test/e2e_binius.py ]; then run e2e_binius test/e2e_binius.py --tamper; fi
if [ -f test/e2e_xaddr.py ]; then run e2e_xaddr test/e2e_xaddr.py; fi

if [ "$FULL" = "1" ]; then
  echo
  echo "== real proofs (FULL=1, about 30s) =="
  FULL=1 run test_cum_tree test/test_cum_tree.py
fi

if [ "$E2E" = "1" ]; then
  echo
  echo "== whole stack (exclusive: reset + start per case, wipes the current data/) =="
  if [ ! -f ../run.sh ]; then
    echo "  (../run.sh not found, skipping whole-stack cases)"
  else
    E2E_MODE="${E2E_MODE:-$(cat ../data/.proof_mode 2>/dev/null || echo "${DEMO_PROOF_MODE:-both}")}"
    case "$E2E_MODE" in zk|tee|both) ;; *) E2E_MODE=both ;; esac
    echo "  tier=$E2E_MODE (restarted before each case)"
    for t in e2e_cci_pair e2e_multi_transfer e2e_transfer_batch e2e_ui_flow auth_onchain_test; do
      if [ ! -f "test/$t.py" ]; then continue; fi
      bash ../run.sh reset > "/tmp/ra_reset_$t.log" 2>&1 \
        || { echo "  ✗ $t: reset failed (see /tmp/ra_reset_$t.log)"; BAD+=("$t-reset"); continue; }
      bash ../run.sh "$E2E_MODE" start > "/tmp/ra_start_$t.log" 2>&1 \
        || { echo "  ✗ $t: start failed (see /tmp/ra_start_$t.log)"; BAD+=("$t-start"); continue; }
      run "$t" "test/$t.py"
    done
  fi
fi

t3=$(date +%s)
echo
echo "================ summary ================"
echo "  passed ${#OK[@]} cases / failed ${#BAD[@]} / total $((t3-t0))s"
if [ ${#BAD[@]} -gt 0 ]; then
  echo "  failed: ${BAD[*]}"
  exit 1
fi
echo "  all passed ✅"
exit 0
