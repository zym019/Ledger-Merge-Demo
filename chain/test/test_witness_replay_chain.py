#!/usr/bin/env python3
import os
import shutil
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
CHAIN_DIR = os.path.dirname(HERE)
sys.path.insert(0, CHAIN_DIR)
sys.path.insert(0, HERE)

import test_offline_only as TO
from chain import derive_user_priv
from model import Transaction

A = b"alice"
_PASS, _FAIL = 0, 0


def check(name, cond, detail=""):
    global _PASS, _FAIL
    if cond:
        _PASS += 1
        print(f"  \u2713 {name}")
    else:
        _FAIL += 1
        print(f"  \u2717 {name}" + (f"\n      {detail}" if detail else ""))


def missing_inputs(c, blk):
    w = c._gen_witness.get(blk.height) or {}
    amt = w.get("amount_lookup") or {}
    miss = []
    for tx in blk.txs:
        for i in tx.inputs:
            k = (c.chain_id, i.ref_txid, int(i.index))
            if amt.get(k, 0) <= 0:
                miss.append((tx.remark, i.ref_txid.hex()[:12], int(i.index)))
    return miss


def make_pair(tmp, name="c1"):
    c = TO.make_chain(os.path.join(tmp, name))
    TO.seed(c, [(A, 1000)])
    priv = derive_user_priv(c.user_master, "alice")
    plan = c.build_cco_plan("alice", 600, "x2")
    split = Transaction.from_json(plan["split"]["tx"])
    cco = Transaction.from_json(plan["cco"]["tx"])
    cco.inputs[0].sign(priv, cco)
    c.submit_cco_plan(plan["split"]["tx"], plan["cco"]["tx"],
                      cco.inputs[0].permit.hex(), pair_id=plan["pair_id"])
    return c, split, cco


def case_runtime(tmp):
    print("\n[1] block witness: in-block outputs are in the table and every input is queryable")
    c, split, cco = make_pair(tmp)
    _z0 = c._utxo_tree()["root"]
    blk = c.pack_block()
    check("2 txs in the block (split + cco)", blk is not None and len(blk.txs) == 2,
          [t.remark for t in (blk.txs if blk else [])])
    w = c._gen_witness[blk.height]
    _k = (c.chain_id, split.txid, 0)
    check("split out[0] (600) is in the table", w["amount_lookup"].get(_k) == 600,
          w["amount_lookup"].get(_k))
    check("the addr table is filled in too (alice)", bytes(w["addr_lookup"].get(_k) or b"") == A,
          w["addr_lookup"].get(_k))
    check("every input in the block is queryable (no zero amounts)", not missing_inputs(c, blk),
          missing_inputs(c, blk))

    print("\n[2] cross-chain outputs (dst != this chain) stay out of the table")
    _kk = (c.chain_id, cco.txid, 0)
    check("the cco cross-chain output is not in the amount table", _kk not in w["amount_lookup"], _kk)
    check("nor in the addr table", _kk not in w["addr_lookup"], _kk)

    print("\n[3] utxo_tree_in (z0) is still the **pre-block** state")
    check("the z0 root == the tree from before the block", (w["utxo_tree_in"] or {}).get("root") == _z0,
          ((w["utxo_tree_in"] or {}).get("root"), _z0))
    check("the tree changed after the block (z0 was not polluted by in-block outputs)",
          c._utxo_tree()["root"] != _z0)


def case_replay(tmp):
    print("\n[4] rebuilding the witness after a restart: the split->cco input amount is still queryable (the core regression)")
    c, split, cco = make_pair(tmp, "c2")
    blk = c.pack_block()
    check("precondition: the block witness hits 600",
          c._gen_witness[blk.height]["amount_lookup"].get(
              (c.chain_id, split.txid, 0)) == 600)
    check("precondition: the block witness has nothing missing", not missing_inputs(c, blk))

    c2 = TO.make_chain(os.path.join(tmp, "c2"))
    check("the block count matches after a restart", len(c2.blocks) == len(c.blocks),
          (len(c2.blocks), len(c.blocks)))
    _w2 = c2._gen_witness.get(blk.height)
    check("a witness is still built for that block after the restart", _w2 is not None, sorted(c2._gen_witness))
    _k = (c2.chain_id, split.txid, 0)
    check("the rebuilt witness hits 600 (before the fix it was None => the circuit took 0)",
          (_w2 or {}).get("amount_lookup", {}).get(_k) == 600,
          (_w2 or {}).get("amount_lookup", {}).get(_k))
    check("the rebuilt witness has nothing missing (every in-block input has an amount)",
          not missing_inputs(c2, c2.blocks[blk.height]),
          missing_inputs(c2, c2.blocks[blk.height]))

    print("\n[5] the ledger is consistent after the rebuild")
    _ua = [u for u in c2.utxos.values()
           if bytes(u.addr) == A and c2._is_local(u)]
    check("alice ends the block with 1 coin of 400", len(_ua) == 1 and int(_ua[0].amount) == 400,
          [int(u.amount) for u in _ua])
    check("the end-of-block balance is 400", int(c2.balance) == 400, c2.balance)
    check("the UTXO key set matches", {u.key() for u in c2.utxos.values()} ==
          {u.key() for u in c.utxos.values()})

    print("\n[6] _fill_wit_lookups is idempotent (existing entries are kept)")
    _amt = {_k: 999}
    c2._fill_wit_lookups(c2.blocks[blk.height].txs, _amt, {})
    check("an existing amount stays 999", _amt.get(_k) == 999, _amt.get(_k))
    _amt2 = {}
    c2._fill_wit_lookups(c2.blocks[blk.height].txs, _amt2, {})
    check("an empty table gets filled with 600", _amt2.get(_k) == 600, _amt2.get(_k))


def case_single(tmp):
    print("\n[7] a full export (single, no split) is unaffected")
    c = TO.make_chain(os.path.join(tmp, "c3"))
    TO.seed(c, [(A, 1000)])
    priv = derive_user_priv(c.user_master, "alice")
    plan = c.build_cco_plan("alice", 1000, "x2")
    cco = Transaction.from_json(plan["cco"]["tx"])
    cco.inputs[0].sign(priv, cco)
    c.submit_cco_plan(None, plan["cco"]["tx"], cco.inputs[0].permit.hex(),
                      pair_id=plan["pair_id"])
    blk = c.pack_block()
    check("1 tx in the block", blk is not None and len(blk.txs) == 1,
          [t.remark for t in (blk.txs if blk else [])])
    check("the input (the 1000 coin from before the block) is queryable", not missing_inputs(c, blk),
          missing_inputs(c, blk))
    c2 = TO.make_chain(os.path.join(tmp, "c3"))
    check("still queryable after a restart", not missing_inputs(c2, c2.blocks[blk.height]),
          missing_inputs(c2, c2.blocks[blk.height]))


def main():
    tmp = tempfile.mkdtemp(prefix="witrep_")
    try:
        case_runtime(os.path.join(tmp, "a"))
        case_replay(os.path.join(tmp, "b"))
        case_single(os.path.join(tmp, "c"))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    print(f"\n== {_PASS} passed, {_FAIL} failed ==")
    return 1 if _FAIL else 0


if __name__ == "__main__":
    sys.exit(main())
