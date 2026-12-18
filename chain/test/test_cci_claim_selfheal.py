#!/usr/bin/env python3
import copy
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
CHAIN_DIR = os.path.dirname(HERE)
sys.path.insert(0, CHAIN_DIR)
sys.path.insert(0, HERE)

import test_ref_rebuild as RB

YN = RB.YN
PASS, FAIL = [], []


def check(name, cond, extra=""):
    (PASS if cond else FAIL).append(name)
    print(("  [OK] " if cond else "  [XX] ") + name + (("   " + extra) if extra else ""))


def main():
    print("== scenario: x2 imports a cross-chain output from x1 => the claim is lost => self-healed => mined and landed ==")
    x1, x2 = RB.new_chain("x1"), RB.new_chain("x2")
    for _cid in ("x1", "x2"):
        YN.register({"chain_id": _cid, "url": "http://127.0.0.1:9000"})

    RB.mint(x1, "alice", 600000)
    RB.mine(x1)
    RB.spend(x1, "alice", [("bob", 600000, "x2")], "cco-to-x2")
    b_src, _ = RB.mine(x1)
    if YN.PENDING:
        YN.seal({})
    cco = [(t.txid.hex(), k) for t in b_src.txs
           for k, o in enumerate(t.outputs) if o.dst == "x2"][0]
    u = RB.spv_import(x2, x1, b_src, cco[0], cco[1])

    r1 = x2._auto_claim_cci(u)
    check("1 claim is automatically pooled after the import",
          r1.get("ok") and len(x2.mempool) == 1, str(r1))
    check("health.cci_unclaimed records 1",
          x2.health().get("cci_unclaimed") == 1,
          str(x2.health().get("cci_unclaimed")))

    r2 = x2.sweep_pending_claims()
    check("a claim is already in the pool => pending, no duplicate tx is made",
          r2.get("pending") == 1 and r2.get("claimed") == 0
          and len(x2.mempool) == 1, str(r2))

    x2.mempool.clear()
    x2.mempool_since = None
    x2.xin_pending.clear()
    x2.xout_pending.clear()

    _ti = next(i for i, t in enumerate(b_src.txs) if t.txid.hex() == cco[0])
    _q = x1._y_query("/inclusion", {"chain_id": "x1", "height": b_src.height})
    assert _q and _q.get("exists"), "y has not recorded the block, cannot build a push package"
    _pkt = x1._push_payload(b_src, _ti, b_src.txs[_ti], cco[1],
                            b_src.txs[_ti].outputs[cco[1]], _q)
    _dup = x2.import_cco(_pkt)
    check("a duplicate delivery (full package) only returns duplicate and does not touch the ledger (the mempool is still empty)",
          _dup.get("duplicate") is True and "cci_claim" not in _dup
          and not x2.mempool, str(_dup))

    _bad = copy.deepcopy(_pkt)
    _sb = _bad["tx_spv"]["siblings"]
    assert _sb, "the sparse path should not be empty"
    _sb[0] = ("0" if _sb[0][0] != "0" else "1") + _sb[0][1:]
    _r_bad = x2.import_cco(_bad)
    check("a package with a forged SPV cannot get duplicate (verify first, then dedupe)",
          _r_bad.get("ok") is False, str(_r_bad))

    r3 = x2.sweep_pending_claims()
    check("1 tx is self-healed back after being dropped from the pool",
          r3.get("claimed") == 1 and len(x2.mempool) == 1, str(r3))
    tx = x2.mempool[0]
    check("what is made up is a 1in/1out equal-amount signature-free claim (input = the imported coin)",
          len(tx.inputs) == 1 and len(tx.outputs) == 1
          and tx.inputs[0].key == u.key()
          and tx.outputs[0].amount == u.amount
          and tx.outputs[0].addr == u.addr
          and tx.outputs[0].dst == x2.chain_id
          and not tx.inputs[0].permit,
          f"in={len(tx.inputs)} out={len(tx.outputs)} "
          f"amt={tx.outputs[0].amount}")

    r4 = x2.sweep_pending_claims()
    check("a repeated sweep is idempotent (pending, no accumulation)",
          r4.get("pending") == 1 and len(x2.mempool) == 1, str(r4))

    _blk, rep = RB.mine(x2)
    check("y accepts the claim block", rep.get("accepted") is True, str(rep))
    check("cci_unclaimed goes to zero after landing",
          x2.health().get("cci_unclaimed") == 0,
          str(x2.health().get("cci_unclaimed")))
    _bob = [v for v in x2.utxos.values() if v.addr == b"bob"]
    check("bob receives 1 native in-chain UTXO of the same amount",
          len(_bob) == 1 and x2._is_local(_bob[0])
          and _bob[0].amount == 600000 and _bob[0].dst == x2.chain_id,
          str([(v.amount, v.dst) for v in _bob]))
    r5 = x2.sweep_pending_claims()
    check("after landing the sweep has nothing to do (checked=0)", r5.get("checked") == 0, str(r5))

    x2._claim_sweep_ms = 0
    a = x2.sweep_pending_claims(throttle_s=60)
    b = x2.sweep_pending_claims(throttle_s=60)
    check("throttle_s takes effect (the second time skipped=throttled)",
          a.get("skipped") != "throttled" and b.get("skipped") == "throttled",
          f"{a.get('skipped')} / {b.get('skipped')}")
    x2._claim_sweep_ms = 0
    x2._ledger_incomplete = True
    try:
        c = x2.sweep_pending_claims()
    finally:
        x2._ledger_incomplete = False
    check("no ledger change during a rebuild (skipped=ledger_incomplete)",
          c.get("skipped") == "ledger_incomplete", str(c))

    print("\npassed {} / failed {}".format(len(PASS), len(FAIL)))
    if FAIL:
        print("failures: ", FAIL)
    return 1 if FAIL else 0


if __name__ == "__main__":
    raise SystemExit(main())
