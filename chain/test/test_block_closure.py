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
from model import Transaction, TxIn, TxOut, UTXO, tx_tree_root_sparse

A, B, Cc = b"alice", b"bob", b"carol"
_PASS, _FAIL = 0, 0


def check(name, cond, detail=""):
    global _PASS, _FAIL
    if cond:
        _PASS += 1
        print(f"  \u2713 {name}")
    else:
        _FAIL += 1
        print(f"  \u2717 {name}" + (f"\n      {detail}" if detail else ""))


def addr_counts(c):
    g = {}
    for u in c.utxos.values():
        if c._is_local(u):
            g[bytes(u.addr)] = g.get(bytes(u.addr), 0) + 1
    return g


def total_local(c):
    return sum(int(u.amount) for u in c.utxos.values() if c._is_local(u))


def add_shadow(c, pub, amount):
    u = UTXO(c.chain_id, os.urandom(32), 0, int(amount), bytes(pub), c.chain_id)
    u.slot = c.next_idx
    c.utxo_slots[u.key()] = c.next_idx
    c.next_idx += 1
    c.utxos[u.key()] = u
    return u


def pay(c, frm, to, amount, remark="t"):
    u = TO.utxos_of(c, frm)[0]
    _in = int(u.amount)
    assert 0 < int(amount) <= _in, (frm, u, amount)
    outs = [TxOut(int(amount), bytes(to), c.chain_id)]
    if _in - int(amount) > 0:
        outs.append(TxOut(_in - int(amount), bytes(frm), c.chain_id))
    tx = Transaction([TxIn(u.txid, u.index, c.chain_id, frm)], outs, remark, None,
                     chain_id=c.chain_id, ts=int(time.time() * 1000))
    tx.inputs[0].sign(derive_user_priv(c.user_master, frm.decode()), tx)
    return tx


def mine(c, txs):
    with c._lock:
        return c._pack_block(list(txs), None)


def case_one(tmp):
    print("\n[1] two coins in the block => a self 2->1 is appended automatically (1 coin at the end)")
    c = TO.make_chain(os.path.join(tmp, "c1"))
    TO.seed(c, [(A, 1000), (B, 1000)])
    add_shadow(c, A, 500)
    check("setup: alice holds 2 coins before the block", addr_counts(c).get(A) == 2, addr_counts(c))
    _bal0 = total_local(c)
    tx = pay(c, B, Cc, 100)
    blk = mine(c, [tx])
    check("a block was produced", blk is not None)
    check("1 closed-loop tx was appended", len(blk.txs) == 2, [t.remark for t in blk.txs])
    check("the closed-loop tx remark is recognisable",
          str(getattr(blk.txs[-1], "remark", "")).startswith("consolidate:"),
          getattr(blk.txs[-1], "remark", None))
    check("alice holds exactly 1 coin at the end of the block", addr_counts(c).get(A) == 1, addr_counts(c))
    _ua = TO.utxos_of(c, A)[0]
    check("the amount is merged into 1500", int(_ua.amount) == 1500, int(_ua.amount))
    check("txroot is consistent with blk.txs",
          blk.txroot == tx_tree_root_sparse([t.txid.hex() for t in blk.txs]))
    check("total supply is conserved (the 100 sent to carol stays on chain, nothing minted)",
          total_local(c) == _bal0, f"{_bal0} -> {total_local(c)}")
    try:
        c._assert_balance_ok()
        check("the end-of-block balance check passes", True)
    except Exception as e:
        check("the end-of-block balance check passes", False, e)


def case_noop(tmp):
    print("\n[2] no duplicate coins => nothing is appended")
    c = TO.make_chain(os.path.join(tmp, "c2"))
    TO.seed(c, [(A, 1000), (B, 1000)])
    blk = mine(c, [pay(c, B, Cc, 100)])
    check("exactly 1 tx in the block (no noise)", len(blk.txs) == 1,
          [t.remark for t in blk.txs])
    check("every address still holds 1 coin",
          all(v == 1 for v in addr_counts(c).values()), addr_counts(c))


def case_three(tmp):
    print("\n[4] three coins => two self 2->1 txs in the same block converge to 1")
    c = TO.make_chain(os.path.join(tmp, "c4"))
    TO.seed(c, [(A, 1000), (B, 1000)])
    add_shadow(c, A, 500)
    add_shadow(c, A, 250)
    check("setup: alice holds 3 coins before the block", addr_counts(c).get(A) == 3, addr_counts(c))
    blk = mine(c, [pay(c, B, Cc, 100)])
    check("2 closed-loop txs are appended", len(blk.txs) == 3, [t.remark for t in blk.txs])
    check("alice holds exactly 1 coin at the end of the block", addr_counts(c).get(A) == 1, addr_counts(c))
    check("the amount is merged into 1750", int(TO.utxos_of(c, A)[0].amount) == 1750,
          int(TO.utxos_of(c, A)[0].amount))


def case_mempool(tmp):
    print("\n[5] a mempool tx referencing a to-be-merged UTXO => it steps aside")
    c = TO.make_chain(os.path.join(tmp, "c5"))
    TO.seed(c, [(A, 1000), (B, 1000)])
    _shadow = add_shadow(c, A, 500)
    _u = c.utxos[_shadow.key()]
    _tx2 = Transaction([TxIn(_u.txid, _u.index, c.chain_id, A)],
                       [TxOut(500, Cc, c.chain_id)], "user-spend", None,
                       chain_id=c.chain_id, ts=int(time.time() * 1000))
    _tx2.inputs[0].sign(derive_user_priv(c.user_master, "alice"), _tx2)
    c._submit(_tx2)
    check("1 tx in the mempool before the block", len(c.mempool) == 1)
    blk = mine(c, [pay(c, B, Cc, 100)])
    check("a closed-loop tx is still appended", len(blk.txs) == 2, [t.remark for t in blk.txs])
    check("alice holds exactly 1 coin at the end of the block", addr_counts(c).get(A) == 1, addr_counts(c))
    check("the conflicting mempool tx stepped aside", len(c.mempool) == 0,
          [t.remark for t in c.mempool])


def case_all_blocks(tmp):
    print("\n[6] several blocks in a row: no address exceeds 1 coin at any block end")
    c = TO.make_chain(os.path.join(tmp, "c6"))

    def _mine_check(txs, tag):
        blk = mine(c, txs)
        g = addr_counts(c)
        check(f"h{blk.height} ends with <=1 coin ({tag})", all(v <= 1 for v in g.values()), g)
        check(f"h{blk.height} txroot is consistent",
              blk.txroot == tx_tree_root_sparse([t.txid.hex() for t in blk.txs]))
        return blk

    TO.seed(c, [(A, 1000), (B, 1000)])
    add_shadow(c, A, 300)
    _b1 = _mine_check([pay(c, B, Cc, 100)], "alice has two coins")
    check("h1 appended a closed-loop tx", len(_b1.txs) == 2, [t.remark for t in _b1.txs])
    add_shadow(c, B, 700)
    _b2 = _mine_check([pay(c, A, Cc, 200)], "bob has two coins + carol receives twice")
    _rm2 = [t.remark for t in _b2.txs]
    check("h2 appended a closed-loop tx for bob", any(r == "consolidate:bob" for r in _rm2), _rm2)
    check("every closed-loop tx of h2 is inside that block", len(_b2.txs) == len(set(_b2.txs)), _rm2)
    check("the end-of-block snapshot has <=1 coin everywhere",
          all(v <= 1 for v in addr_counts(c).values()), addr_counts(c))


def main():
    tmp = tempfile.mkdtemp(prefix="block_closure_")
    try:
        case_one(tmp)
        case_noop(tmp)
        case_three(tmp)
        case_mempool(tmp)
        case_all_blocks(tmp)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    print(f"\n== result: {_PASS} passed / {_FAIL} failed ==")
    return 1 if _FAIL else 0


if __name__ == "__main__":
    sys.exit(main())
