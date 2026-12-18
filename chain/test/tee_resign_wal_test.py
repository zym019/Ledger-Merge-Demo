#!/usr/bin/env python3
import os
import json
import secrets
import sys

_DEMO_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(_DEMO_ROOT, "chain"))

import state_commit as SC
from enclave_core import SgxEnclave, seal_state

PASS, FAIL = [], []


def check(name, cond, extra=""):
    (PASS if cond else FAIL).append(name)
    print(("  [OK] " if cond else "  [XX] ") + name
          + (("   " + str(extra)[:160]) if extra and not cond else ""))


def build_delta(core, cid, bh, prev, with_resp):
    sd = SC.ledger_digest(cid, {})
    sc_prev = SC.genesis_commit(cid)
    sc = SC.step(sc_prev, bh, sd)
    payload = {"v": 1, "chain": cid, "block_hash": bh, "height": 0, "ts": 1,
               "prev": prev, "delta": {}, "yheads_add": [], "ysegs_add": [],
               "sd": sd, "sc": sc, "sc_prev": sc_prev, "ycursor": -1}
    resp = {"member": core.member, "partial_sig": "ab" * 48,
            "mark": "00" * 32, "v": 2, "balance": 0,
            "hash_y": "00" * 32, "height_y": "00" * 32,
            "msg": "11" * 32, "block_hash": bh,
            "state_commit": sc, "state_commit_prev": sc_prev, "state_digest": sd}
    if with_resp:
        payload["resp"] = resp
    return seal_state(json.dumps(payload, sort_keys=True).encode(), core.measurement), resp


def main():
    cid = "x1"
    bh = "cd" * 32
    core = SgxEnclave("t1", secrets.token_hex(32), 4,
                      ["t1", "t2", "t3", "t4"])

    print("== 1. a WAL record with resp => the cache is usable after replay ==")
    blob, resp = build_delta(core, cid, bh, "00" * 32, with_resp=True)
    core.import_delta(blob)
    got = (core._cache.get(cid) or {}).get(bh) or {}
    check("the cursor has advanced", core._cursor.get(cid) == bh, core._cursor.get(cid))
    check("the block is in the cache", bool(got), list(core._cache.get(cid) or {}))
    check("partial_sig matches what is on disk", got.get("partial_sig") == resp["partial_sig"],
          got.get("partial_sig"))
    check("state_commit matches", got.get("state_commit") == resp["state_commit"])

    print("\n== 2. an old record without resp => the cache is still empty (legacy behavior, no worse) ==")
    core2 = SgxEnclave("t1", secrets.token_hex(32), 4,
                       ["t1", "t2", "t3", "t4"])
    blob2, _ = build_delta(core2, cid, bh, "00" * 32, with_resp=False)
    core2.import_delta(blob2)
    check("the cursor has advanced", core2._cursor.get(cid) == bh)
    check("the cache is empty (the old format cannot be re-signed, as expected)",
          not (core2._cache.get(cid) or {}).get(bh))

    print("\n" + "=" * 56)
    print(f"passed {len(PASS)} / failed {len(FAIL)}")
    for f in FAIL:
        print("  ✗", f)
    return 0 if not FAIL else 1


if __name__ == "__main__":
    sys.exit(main())
