import os
import sys

_HERE = os.path.dirname(os.path.abspath(__file__))
CHAIN_DIR = os.path.dirname(_HERE)
sys.path.insert(0, CHAIN_DIR)
sys.path.insert(0, _HERE)

from zkcore import zk_export as ZE
from zkcore import step_xaddr as SXA
from zkcore.hashing import blake3_hash
import e2e_binius as E
import e2e_xaddr as E2E

PASS, FAIL = [], []
IDX = {n: i for i, n in enumerate(SXA.STATE_NAMES)}


def check(name, ok, detail=""):
    (PASS if ok else FAIL).append(name)
    print(("  [ ok ] " if ok else "  [FAIL] ") + name
          + (("  ← " + detail) if detail else ""))


def build_payload():
    z0, vals_all, steps_in, trees_all = E2E.build_block()
    k = len(vals_all)
    vals = vals_all[:k]
    trees = steps_in[k] if k < len(steps_in) else trees_all
    zn, _bal = E.final_state(z0, vals, trees)
    states = []
    for _k in range(1, k + 1):
        _tr = steps_in[_k] if _k < len(steps_in) else trees_all
        _s, _ = E.final_state(z0, vals[:_k], _tr)
        states.append([ZE._hex32(int(x)) for x in _s])
    payload = ZE.export_block(vals, z0, [ZE._hex32(int(x)) for x in zn],
                              circuit_id="xaddr_e2e_binius")
    payload["states"] = states
    payload["chip"] = True
    return payload, z0, zn


def build_payload_h1(ts, prev_ts):
    z0, vals_all, steps_in, trees_all = E2E.build_block()
    k = len(vals_all)
    vals = [dict(v) for v in vals_all[:k]]
    z0 = list(z0)
    z0[IDX["prev_height"]] = int(0)
    z0[IDX["prev_ts"]] = int(prev_ts)
    for v in vals:
        v["block_ts"] = int(ts)
        v["height"] = int(1)
    trees = steps_in[k] if k < len(steps_in) else trees_all
    zn, _ = E.final_state(z0, vals, trees)
    states = []
    for _k in range(1, k + 1):
        _tr = steps_in[_k] if _k < len(steps_in) else trees_all
        _st, _ = E.final_state(z0, vals[:_k], _tr)
        states.append([ZE._hex32(int(x)) for x in _st])
    payload = ZE.export_block(
        vals, z0, [ZE._hex32(int(x)) for x in zn],
        circuit_id="xaddr_e2e_binius")
    payload["states"] = states
    payload["chip"] = True
    return payload, z0, zn


def try_prove(exe, payload):
    try:
        r = ZE.cli_prove(exe, payload)
        return bool(r.get("ok")), str(r.get("msg") or "")[:110], r
    except Exception as e:
        return False, f"{type(e).__name__}: {e}"[:110], {}


def main():
    exe = ZE.require_exe(os.environ.get("ZK_EXE") or "")
    payload, z0, zn = build_payload()

    ok, msg, _r = try_prove(exe, payload)
    check("baseline: the h0 block (prev_height=0 / block_hash=0) can produce a proof", ok, msg)
    if not ok:
        print("\nthe baseline failed, later cases are meaningless"); _done()

    p = {**payload}
    z = list(payload["z0"])
    z[IDX["prev_height"]] = ZE._hex32(5)
    p["z0"] = z
    ok, msg, _r = try_prove(exe, p)
    check("A altering z0.prev_height (5 != height-1) => no proof can be produced", not ok, msg)

    p = {**payload}
    z = list(payload["z0"])
    z[IDX["block_hash"]] = ZE._hex32(0x1234)
    p["z0"] = z
    ok, msg, _r = try_prove(exe, p)
    check("B altering z0.block_hash (genesis must be all zeros) => no proof can be produced", not ok, msg)

    calc = blake3_hash([int(z0[IDX["chain_id"]]), 0,
                        int(z0[IDX["block_hash"]]), int(zn[IDX["txroot"]]), 0])
    check("C the off-chain recomputed header hash == the circuit zn.block_hash",
          calc == int(zn[IDX["block_hash"]]),
          "calc=%s zn=%s" % (hex(calc)[:18], hex(int(zn[IDX["block_hash"]]))[:18]))

    p_eq, _z_eq, _ = build_payload_h1(100, 100)
    ok, msg, _r = try_prove(exe, p_eq)
    check("D a non-genesis ts == prev_ts (equal) => no proof can be produced", not ok, msg)

    p_gt, _z_gt, zn_gt = build_payload_h1(101, 100)
    ok, msg, _r = try_prove(exe, p_gt)
    check("E a non-genesis ts == prev_ts+1 => a proof can be produced (control)", ok, msg)
    if ok:
        check("E' the final zn.prev_ts == this block ts",
              int(zn_gt[IDX["prev_ts"]]) == 101,
              "zn.prev_ts=%s" % int(zn_gt[IDX["prev_ts"]]))

    p = {**payload}
    z = list(payload["z0"])
    z[IDX["prev_ts"]] = ZE._hex32(12345)
    p["z0"] = z
    ok, msg, _r = try_prove(exe, p)
    check("F a genesis z0.prev_ts != 0 => no proof can be produced", not ok, msg)

    _done()


def _done():
    print("\nresult: %d passed / %d failed" % (len(PASS), len(FAIL)))
    sys.exit(1 if FAIL else 0)


if __name__ == "__main__":
    main()
