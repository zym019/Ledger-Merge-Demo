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
from chain import ChainError, derive_user_priv
from model import Transaction, TxIn, TxOut
from zkcore import step_xaddr as SXA
from zkcore import zkp as Z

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


def case_keys():
    print("\n[1] missing_amount_keys: looks up every input (local + cross-chain)")
    G1, G3 = (bytes([i]) * 32 for i in (0x11, 0x33))
    tx = Transaction(
        inputs=[TxIn(ref_txid=G1, index=0, src_chain="x1", pubkey=A),
                TxIn(ref_txid=G3, index=0, src_chain="x2", pubkey=A)],
        outputs=[TxOut(10, A, "x1")], chain_id="x1", ts=1)
    amt = {("x1", G1, 0): 5}
    miss = Z.missing_amount_keys([tx], amt)
    check("only the cross-chain input is reported as missing", len(miss) == 1, miss)
    check("the missing entry carries src (x2)", miss and miss[0][0] == "x2", miss)
    check("the missing entry carries the full txid hex", miss and miss[0][1] == G3.hex(), miss)
    check("the missing entry carries index (0)", miss and miss[0][2] == 0, miss)
    check("the local one is not missing => no false positive", all(m[1] != G1.hex() for m in miss), miss)
    amt2 = dict(amt)
    amt2[("x2", G3, 0)] = 3
    check("once filled in => an empty list", Z.missing_amount_keys([tx], amt2) == [],
          Z.missing_amount_keys([tx], amt2))
    check("both missing => two entries", len(Z.missing_amount_keys([tx], {})) == 2,
          Z.missing_amount_keys([tx], {}))
    check("amount_lookup=None => nothing counts as missing (self-consistent mode)",
          Z.missing_amount_keys([tx], None) == [])
    check("a key referenced by two txs is reported once",
          Z.missing_amount_keys([tx, tx], amt) == miss,
          Z.missing_amount_keys([tx, tx], amt))


def _simple_block_with(amount_lookup):
    G = bytes.fromhex("ee" * 32)
    PUB = bytes([2]) * 33
    tx = Transaction(inputs=[TxIn(ref_txid=G, index=0, src_chain="x1", pubkey=PUB)],
                     outputs=[TxOut(60, PUB, "x1"), TxOut(40, PUB, "x1")],
                     chain_id="x1", ts=1)
    ut = SXA.build_tree_sparse(
        {0: SXA.utxo_key_of(int(int.from_bytes(G, "big")), 0, 100)}, SXA.DEPTH)
    add = {("x1", G, 0): PUB} if amount_lookup is not None else None
    return Z._build_block("x1", [tx], ut, None, amount_lookup, add,
                          balance_in=100, next_idx_in=1, height=1)


def case_lib_strict2():
    try:
        _simple_block_with({})
    except Z.WitnessLookupMissing as e:
        check("it raises WitnessLookupMissing", True)
        check("table=amount_lookup", e.table == "amount_lookup", e.table)
        check("the message carries src=x1", "src=x1" in str(e), str(e))
        check("the message carries the full txid", "ee" * 32 in str(e), str(e))
        check("the message carries index=0", "index=0" in str(e), str(e))
        check("the error is not mistaken for an infrastructure failure", not str(e).lower().startswith("timeout"))
    except Exception as e:
        check("it raises WitnessLookupMissing", False, f"{type(e).__name__}: {e}")
    print("\n[3] self-consistent mode (amount_lookup=None) is still allowed: the amount is always 0, matching the circuit")
    try:
        _r = _simple_block_with(None)
        check("no error is raised and a 9-tuple comes back (with the states chain)", isinstance(_r, tuple) and len(_r) == 9,
              len(_r) if isinstance(_r, tuple) else type(_r).__name__)
    except Exception as e:
        check("self-consistent mode must not raise", False, f"{type(e).__name__}: {e}")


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


def case_lib_real(tmp):
    print("\n[4] a real block: delete one entry from the table => prove reports it at once (no more .cco.amt constraint failures)")
    c, split, cco = make_pair(tmp, "c4")
    blk = c.pack_block()
    w = c._gen_witness[blk.height]
    check("precondition: a normal block has nothing missing",
          Z.missing_amount_keys(blk.txs, w["amount_lookup"]) == [],
          Z.missing_amount_keys(blk.txs, w["amount_lookup"]))
    _bad = dict(w["amount_lookup"])
    _k = (c.chain_id, split.txid, 0)
    _bad.pop(_k, None)
    _t0 = __import__("time").time()
    try:
        Z.prove(blk.header(), blk.txs, c._witness(), w["utxo_tree_in"],
                slot_lookup=dict(c.utxo_slots), amount_lookup=_bad,
                addr_lookup=w["addr_lookup"], balance_in=w["bal_in"],
                v=2, tree_y=None, hash_y=0, bal_salt=c.bal_salt,
                xout_tree_in=w["xout_tree_in"], xin_tree_in=w["xin_tree_in"],
                next_idx_in=w["next_idx_in"])
        check("prove raises when an entry is missing", False, "it produced a proof anyway")
    except Z.WitnessLookupMissing as e:
        _dt = __import__("time").time() - _t0
        check("raises WitnessLookupMissing", True)
        check("it names the deleted entry (txid/index)",
              split.txid.hex() in str(e) and "index=0" in str(e), str(e))
        check(f"it fails in milliseconds without touching the prover backend ({_dt:.2f}s < 2s)", _dt < 2.0, f"{_dt:.2f}s")
    except Exception as e:
        check("raises WitnessLookupMissing", False, f"{type(e).__name__}: {e}")


def case_pack_rollback(tmp):
    print("\n[5] chain layer: a missing entry at block time => ChainError(WIT_LOOKUP) and a full rollback")
    c = TO.make_chain(os.path.join(tmp, "c5"))
    TO.seed(c, [(A, 1000)])
    priv = derive_user_priv(c.user_master, "alice")
    plan = c.build_cco_plan("alice", 600, "x2")
    cco = Transaction.from_json(plan["cco"]["tx"])
    cco.inputs[0].sign(priv, cco)
    c.submit_cco_plan(plan["split"]["tx"], plan["cco"]["tx"],
                      cco.inputs[0].permit.hex(), pair_id=plan["pair_id"])
    _n_blk, _n_pool, _bal = len(c.blocks), len(c.mempool), int(c.balance)
    _n_utxo = len(c.utxos)

    _orig = Z.missing_amount_keys
    Z.missing_amount_keys = lambda txs, amt: [("x1", "ab" * 32, 0)]
    try:
        try:
            c.pack_block()
            check("block production is refused when an entry is missing", False, "a block was produced anyway")
        except ChainError as e:
            check("it raises ChainError with code=WIT_LOOKUP", e.code == "WIT_LOOKUP", e.code)
            check("the message says the witness amount table is missing", "witness amount table is missing" in str(e), str(e))
    finally:
        Z.missing_amount_keys = _orig

    check("the block count is unchanged", len(c.blocks) == _n_blk, (len(c.blocks), _n_blk))
    check("the mempool is restored intact (no tx was lost)", len(c.mempool) == _n_pool,
          (len(c.mempool), _n_pool))
    check("the balance is unchanged", int(c.balance) == _bal, (int(c.balance), _bal))
    check("the UTXO count is unchanged", len(c.utxos) == _n_utxo, (len(c.utxos), _n_utxo))
    check("no witness cache is left for that height", c._gen_witness.get(len(c.blocks)) is None)
    check("no tx file was written for that height",
          not c.store.list_tx_files(len(c.blocks)), c.store.list_tx_files(len(c.blocks)))


def case_prove_precheck(tmp):
    print("\n[6] chain layer: a missing entry before proving => a deterministic failure (the backend is never called)")
    c, split, cco = make_pair(tmp, "c6")
    blk = c.pack_block()
    h = blk.height
    _w = c._gen_witness[h]
    _k = (c.chain_id, split.txid, 0)
    check("precondition: the witness has that entry", _w["amount_lookup"].get(_k) == 600,
          _w["amount_lookup"].get(_k))
    _w["amount_lookup"].pop(_k)

    _called = {"n": 0}
    _orig = Z.prove

    def _spy(*a, **kw):
        _called["n"] += 1
        return {}

    Z.prove = _spy
    try:
        _ok = c._prove_and_submit_one(h)
    finally:
        Z.prove = _orig
    check("it returns False (nothing is submitted)", _ok is False, _ok)
    check("the prover backend is never called", _called["n"] == 0, _called["n"])
    _rec = c._prove_fails.get(h)
    check("one deterministic failure is recorded", _rec is not None and _rec[0] == 1, _rec)
    check("the reason names the missing entry (not .cco.amt)",
          _rec is not None and "witness amount table is missing" in _rec[1]
          and ".cco.amt" not in _rec[1], (_rec or [None, None])[1])


def main():
    tmp = tempfile.mkdtemp(prefix="witfail_")
    try:
        case_keys()
        case_lib_strict2()
        case_lib_real(tmp)
        case_pack_rollback(tmp)
        case_prove_precheck(tmp)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    print(f"\nresult: {_PASS} passed / {_FAIL} failed")
    return 1 if _FAIL else 0


if __name__ == "__main__":
    sys.exit(main())
