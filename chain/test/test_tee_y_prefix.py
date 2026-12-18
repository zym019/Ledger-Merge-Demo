import os
import sys
import tempfile

_CHAIN_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, _CHAIN_DIR)
sys.path.insert(0, os.path.join(_CHAIN_DIR, "test"))

os.environ.setdefault("POC_ALLOW_NOPROOF", "1")
os.environ["DEMO_ZKP_BACKEND"] = "python-noproof"
os.environ.setdefault("POC_ALLOW_SIM", "1")
os.environ.setdefault("DEMO_TEE_BACKEND", "sim")
os.environ["DEMO_SIM_KEYFILE"] = os.path.join(
    tempfile.mkdtemp(prefix="poc_tee_prefix_"), "sim_key.json")

import _scaffold_tee_verify as T

PASS, FAIL = [], []


def check(name, cond, extra=""):
    (PASS if cond else FAIL).append(name)
    print(("  [OK] " if cond else "  [XX] ") + name + (("   " + extra) if extra else ""))


def mine_with_log(c, blk):
    logs = []
    _log = c.log
    c.log = lambda *a, **k: (logs.append(" ".join(str(x) for x in a)), _log(*a, **k))
    try:
        ok = c._prove_and_submit_one(blk.height)
    finally:
        c.log = _log
    return ok, "\n".join(logs)


def strip_y_seg(c):
    tc = c._tee_client()
    orig = tc.attest_block

    def _patched(chain_id, height, prev, txroot, mark, block_data=None):
        bd = dict(block_data or {})
        bd["y_chain_new"] = []
        return orig(chain_id, height, prev, txroot, mark, block_data=bd)

    tc.attest_block = _patched
    return orig


def main():
    x1 = T.x1
    print("== A. a pure-authorization block references a **higher** y header but does not submit the y segment ==")
    T.mint(x1, "alice", 600000)
    blk1 = x1.pack_block()
    ok1, log1 = mine_with_log(x1, blk1)
    check("baseline: an issuance block with the submission passes", ok1 is True, log1[-160:])

    T.YN.seal({})
    T.mint(x1, "alice", 1000)
    blk2 = x1.pack_block()
    _orig = strip_y_seg(x1)
    ok2, log2 = mine_with_log(x1, blk2)
    x1._tee_client().attest_block = _orig
    check("A1 without the y segment => rejected", ok2 is False, log2[-200:])
    _a2 = log2.lower()
    check('A2 the rejection reason names the missing y prefix',
          any(k in _a2 for k in ("prefix", "no local record", "not contiguous", "y height")),
          log2[-200:])

    print("== B. the same block passes after submission (control) ==")
    ok3, log3 = mine_with_log(x1, blk2)
    check("B1 the same block passes after the y segment is submitted", ok3 is True, log3[-200:])

    print("== C. referencing an old y header **already in** the prefix: it should pass without submission ==")
    T.mint(x1, "alice", 500)
    blk3 = x1.pack_block()
    _orig2 = strip_y_seg(x1)
    ok4, log4 = mine_with_log(x1, blk3)
    x1._tee_client().attest_block = _orig2
    _spv = (x1._auth_spv_of(blk3.txs[0], blk3) or {})
    _yh = int(_spv.get("y_h", -1))
    _cur = int(x1._tee_client().ychain_height("x1"))
    if _yh <= _cur:
        check("C1 an old y header passes without submission (no over-rejection)", ok4 is True, log4[-160:])
    else:
        check("C1 a new y header is rejected without submission (same criterion as A)", ok4 is False, log4[-160:])

    print("\npassed {} / failed {}".format(len(PASS), len(FAIL)))
    if FAIL:
        print("failures:", FAIL)
    return 1 if FAIL else 0


if __name__ == "__main__":
    raise SystemExit(main())
