#!/usr/bin/env python3
import os
import shutil
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
CHAIN_DIR = os.path.dirname(HERE)
sys.path.insert(0, CHAIN_DIR)
sys.path.insert(0, HERE)

import test_offline_only as TO
from chain import derive_user_priv
from model import Transaction, TxIn, TxOut, UTXO

A, B, Cc, D = b"alice", b"bob", b"carol", b"dave"
_PASS, _FAIL = 0, 0


def check(name, cond, detail=""):
    global _PASS, _FAIL
    if cond:
        _PASS += 1
        print(f"  \u2713 {name}")
    else:
        _FAIL += 1
        print(f"  \u2717 {name}" + (f"\n      {detail}" if detail else ""))


def utxos_of(c, pub):
    return sorted((u for u in c.utxos.values()
                   if bytes(u.addr) == bytes(pub) and c._is_local(u)),
                  key=lambda u: (int(u.amount), u.txid.hex()))


def pay(c, frm, to, amount, remark="t"):
    u = utxos_of(c, frm)[0]
    _in = int(u.amount)
    outs = [TxOut(int(amount), bytes(to), c.chain_id)]
    if _in - int(amount) > 0:
        outs.append(TxOut(_in - int(amount), bytes(frm), c.chain_id))
    tx = Transaction([TxIn(u.txid, u.index, c.chain_id, frm)], outs, remark, None,
                     chain_id=c.chain_id, ts=int(time.time() * 1000))
    tx.inputs[0].sign(derive_user_priv(c.user_master, frm.decode()), tx)
    return tx


def fake_cci(c, to, amount, remark="cci-land"):
    _txid = os.urandom(32)
    u = UTXO("x2", _txid, 0, int(amount), bytes(to), c.chain_id)
    u.slot = c.next_idx
    c.utxo_slots[u.key()] = c.next_idx
    c.next_idx += 1
    c.utxos[u.key()] = u
    return Transaction([TxIn(_txid, 0, "x2", bytes(to))],
                       [TxOut(int(amount), bytes(to), c.chain_id)],
                       remark, None, chain_id=c.chain_id,
                       ts=int(time.time() * 1000))


def mine(c, txs):
    with c._lock:
        return c._pack_block(list(txs), None)


def case_order(tmp):
    print("\n[1] in-block order: CCO pair > CCI > ordinary")
    c = TO.make_chain(os.path.join(tmp, "c1"))
    TO.seed(c, [(A, 1000), (B, 1000), (Cc, 1000)])
    _priv = derive_user_priv(c.user_master, "alice")
    plan = c.build_cco_plan("alice", 600, "x2")
    _cc = Transaction.from_json(plan["cco"]["tx"])
    _cc.inputs[0].sign(_priv, _cc)
    c.submit_cco_plan(plan["split"]["tx"], plan["cco"]["tx"],
                      _cc.inputs[0].permit.hex(), pair_id=plan["pair_id"])
    _cci = fake_cci(c, D, 100)
    _plain = pay(c, B, Cc, 100)
    c.mempool = [_plain, _cci] + list(c.mempool)
    _ordered = c._prioritize(list(c.mempool))
    _rk = []
    for t in _ordered:
        _r = str(getattr(t, "remark", ""))
        _rk.append("pair" if t.txid.hex() in c._tx_group_of else
                   ("cci" if _r == "cci-land" else "plain"))
    check("the pair first, the CCI in the middle, ordinary txs last",
          _rk == ["pair", "pair", "cci", "plain"], _rk)
    check("inside the pair the split still comes first", str(_ordered[0].remark).startswith("cco-split:"),
          str(_ordered[0].remark))


def case_cci_same_block(tmp):
    print("\n[2] a CCI lands => a self 2->1 is pre-built, pooled as a pair and lands in the same block")
    c = TO.make_chain(os.path.join(tmp, "c2"))
    c._cci_anchor_gate = lambda txs: (list(txs), [], None)
    TO.seed(c, [(D, 500)])
    _cci = fake_cci(c, D, 300)
    r = c._submit(_cci)
    check("the submit response carries paired_consolidate (it was paired at the **entry point**)",
          bool(r.get("paired_consolidate")), r)
    check("2 txs in the mempool (the landing + the consolidation)", len(c.mempool) == 2,
          [str(getattr(t, "remark", "")) for t in c.mempool])
    check("both txs are registered under the same pair",
          len({c._tx_group_of.get(t.txid.hex()) for t in c.mempool}) == 1
          and all(c._tx_group_of.get(t.txid.hex()) for t in c.mempool),
          c._tx_group_of)
    blk = c.pack_block()
    check("a block was produced", blk is not None)
    _rm = [str(getattr(t, "remark", "")) for t in blk.txs]
    check("in one block: the CCI first, the consolidation after",
          len(blk.txs) == 2 and _rm[0] == "cci-land"
          and _rm[1].startswith("consolidate:cci:"), _rm)
    _ud = utxos_of(c, D)
    check("dave ends with exactly 1 coin of 800",
          len(_ud) == 1 and int(_ud[0].amount) == 800,
          [int(u.amount) for u in _ud])
    check("the pair registration is cleaned up", not c._tx_group_of, c._tx_group_of)


def case_cci_first(tmp):
    print("\n[2b] first landing (no old UTXO) => no consolidation is paired")
    c = TO.make_chain(os.path.join(tmp, "c2b"))
    c._cci_anchor_gate = lambda txs: (list(txs), [], None)
    TO.seed(c, [(A, 1000)])
    _cci = fake_cci(c, D, 300)
    r = c._submit(_cci)
    check("paired_consolidate is absent", not r.get("paired_consolidate"), r)
    check("only 1 tx in the mempool", len(c.mempool) == 1, len(c.mempool))
    blk = c.pack_block()
    check("1 tx in the block, no noise consolidation", blk is not None and len(blk.txs) == 1,
          [str(getattr(t, "remark", "")) for t in (blk.txs if blk else [])])
    check("dave holds 1 coin of 300", len(utxos_of(c, D)) == 1
          and int(utxos_of(c, D)[0].amount) == 300)


def case_defer(tmp):
    print("\n[3] a payee address held by a pair => pushed to the next block")
    c = TO.make_chain(os.path.join(tmp, "c3"))
    TO.seed(c, [(A, 1000), (B, 1000), (Cc, 1000)])
    _priv = derive_user_priv(c.user_master, "alice")
    plan = c.build_cco_plan("alice", 600, "x2")
    _cc = Transaction.from_json(plan["cco"]["tx"])
    _cc.inputs[0].sign(_priv, _cc)
    c.submit_cco_plan(plan["split"]["tx"], plan["cco"]["tx"],
                      _cc.inputs[0].permit.hex(), pair_id=plan["pair_id"])
    _to_alice = pay(c, B, A, 100, "pay-alice")
    _to_carol = pay(c, Cc, D, 100, "pay-dave")
    c.mempool.extend([_to_alice, _to_carol])
    _ready = c._group_paired_txs(list(c.mempool))
    _ready = c._defer_into_paired(_ready)
    _rm = [str(getattr(t, "remark", "")) for t in _ready]
    check("both pair txs stay in the block", sum(1 for r in _rm if r.startswith("cco-")) == 2, _rm)
    check("the tx paying alice was pushed to the next block", "pay-alice" not in _rm, _rm)
    check("unrelated txs are unaffected", "pay-dave" in _rm, _rm)
    check("the pushed tx is still in the pool",
          any(str(getattr(t, "remark", "")) == "pay-alice" for t in c.mempool),
          [str(getattr(t, "remark", "")) for t in c.mempool])


def case_cco_same_block(tmp):
    print("\n[4] a CCO 1->2 in one block (the split precedes the cco)")
    c = TO.make_chain(os.path.join(tmp, "c4"))
    TO.seed(c, [(A, 1000)])
    _priv = derive_user_priv(c.user_master, "alice")
    plan = c.build_cco_plan("alice", 600, "x2")
    _cc = Transaction.from_json(plan["cco"]["tx"])
    _cc.inputs[0].sign(_priv, _cc)
    c.submit_cco_plan(plan["split"]["tx"], plan["cco"]["tx"],
                      _cc.inputs[0].permit.hex(), pair_id=plan["pair_id"])
    blk = c.pack_block()
    _rm = [str(getattr(t, "remark", "")) for t in blk.txs]
    check("2 txs in the block, the split first",
          len(blk.txs) == 2 and _rm[0].startswith("cco-split:")
          and _rm[1].startswith("cco-out:"), _rm)
    _ua = utxos_of(c, A)
    check("alice ends with 1 coin of 400", len(_ua) == 1 and int(_ua[0].amount) == 400,
          [int(u.amount) for u in _ua])


def main():
    tmp = tempfile.mkdtemp(prefix="block_priority_")
    try:
        case_order(tmp)
        case_cci_same_block(tmp)
        case_cci_first(tmp)
        case_defer(tmp)
        case_cco_same_block(tmp)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    print(f"\n== result: {_PASS} passed / {_FAIL} failed ==")
    return 1 if _FAIL else 0


if __name__ == "__main__":
    sys.exit(main())
