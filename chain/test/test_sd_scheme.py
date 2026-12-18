import json
import os
import sys

_HERE = os.path.dirname(os.path.abspath(__file__))
CHAIN_DIR = os.path.dirname(_HERE)
sys.path.insert(0, CHAIN_DIR)

import state_commit as SC
from model import block_header_hash_hex
from enclave_core import (SgxEnclave, seal_state, unseal_state,
                          TeeStateGap, TeeError)

PASS, FAIL = [], []
KEY = "11" * 32
MEMBERS = ["t1", "t2", "t3", "t4"]
BH0 = block_header_hash_hex({"chain_id": "x1", "height": 0,
                             "prev": "00" * 32, "txroot": "aa" * 32, "ts": 1})


def check(name, ok, detail=""):
    (PASS if ok else FAIL).append(name)
    print(("  [ ok ] " if ok else "  [FAIL] ") + name
          + (("  ← " + detail) if detail else ""))
    return ok


def _enc(member="t1"):
    return SgxEnclave(member, KEY, 3, MEMBERS, y_pubkey=None)


def _wal(enc, scheme=None, prev="00" * 32, bh=BH0, height=0):
    led = {}
    sd = SC.ledger_digest("x1", led)
    sc = SC.step(SC.genesis_commit("x1"), bh, sd)
    obj = {"v": 1, "chain": "x1", "block_hash": bh, "height": height,
           "prev": prev, "ts": 1,
           "delta": {"uadd": {}, "udel": [], "xout_add": [], "xin_add": [],
                     "auth_add": [], "balance": 0},
           "sd": sd, "sc": sc, "sc_prev": SC.genesis_commit("x1"),
           "yheads_add": [], "ycursor": -1}
    if scheme is not None:
        obj["sd_scheme"] = scheme
    return seal_state(json.dumps(obj, sort_keys=True).encode(), enc.measurement)


def main():
    print("\nA check_scheme")
    ok, why = SC.check_scheme({})
    check("A1 a missing field => read as the old generation and allowed (a payload from before this field)", ok, why)
    ok, why = SC.check_scheme({"sd_scheme": SC.SD_SCHEME})
    check("A2 same generation => allowed", ok, why)
    ok, why = SC.check_scheme({"sd_scheme": "state-root-v9"})
    check("A3 a different generation => rejected, and the reason says the generation changed, not that data is corrupt",
          (not ok) and "commitment algorithm changed" in why, why)

    print("\nB an old payload (no field) still loads")
    e = _enc()
    e.import_delta(_wal(e, scheme=None))
    check("B1 an old WAL replays (the cursor advances)", e.verified_hash("x1") == BH0,
          str(e.verified_hash("x1"))[:16])
    _snap = e.export_snapshot("x1")
    _o = json.loads(unseal_state(_snap, e.measurement).decode())
    check("B2 a freshly exported snapshot carries the current generation", _o.get("sd_scheme") == SC.SD_SCHEME,
          str(_o.get("sd_scheme")))
    del _o["sd_scheme"]
    e2 = _enc()
    e2.import_snapshot(seal_state(json.dumps(_o, sort_keys=True,
                                             ensure_ascii=False).encode(),
                                  e2.measurement), expect_chain="x1")
    check("B3 an old snapshot (sd_scheme removed) still loads",
          e2.verified_hash("x1") == BH0 and e2.state_commit("x1") == e.state_commit("x1"))

    print("\nC a next-generation payload => fail-closed, memory untouched")
    e3 = _enc()
    try:
        e3.import_delta(_wal(e3, scheme="state-root-v9"))
        check("C1 a different-generation WAL must be rejected", False, "it passed anyway")
    except TeeStateGap as ex:
        check("C1 a different-generation WAL must be rejected(TeeStateGap)", True, str(ex)[:70])
    check("C2 after the reject the cursor is still empty (nothing half-written)",
          e3.verified_hash("x1") is None)

    e4 = _enc()
    e4.import_delta(_wal(e4, scheme=None))
    try:
        e4.import_delta(_wal(e4, scheme="state-root-v9"))
        check("C3 a different-generation WAL hitting _seen must not pass as a duplicate write", False, "it passed anyway")
    except TeeStateGap as ex:
        check("C3 a different-generation WAL hitting _seen must not pass as a duplicate write", True, str(ex)[:60])

    _o2 = json.loads(unseal_state(_snap, e.measurement).decode())
    _o2["sd_scheme"] = "state-root-v9"
    e5 = _enc()
    try:
        e5.import_snapshot(seal_state(json.dumps(_o2, sort_keys=True,
                                                 ensure_ascii=False).encode(),
                                      e5.measurement), expect_chain="x1")
        check("C4 a different-generation snapshot must be rejected", False, "it passed anyway")
    except TeeStateGap as ex:
        check("C4 a different-generation snapshot must be rejected(TeeStateGap)", True, str(ex)[:70])
    check("C5 after the reject the ledger is still empty", e5.verified_hash("x1") is None)

    print("\nD a same-generation snapshot loads and the generation is queryable")
    e6 = _enc()
    e6.import_snapshot(_snap, expect_chain="x1")
    check("D1 after loading, the cursor matches the commitment",
          e6.verified_hash("x1") == BH0
          and e6.state_commit("x1") == e.state_commit("x1"))
    check("D2 sd_scheme() is queryable", e6.sd_scheme() == SC.SD_SCHEME,
          e6.sd_scheme())

    print(f"\npassed {len(PASS)} / failed {len(FAIL)}")
    if FAIL:
        print("failures: " + "; ".join(FAIL))
    return 0 if not FAIL else 1


if __name__ == "__main__":
    raise SystemExit(main())
