#!/usr/bin/env python3
import os
import shutil
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)
import test_offline_only as TO
from chain import ChainError, derive_user_priv

A, B, Cc, D = b"alice", b"bob", b"carol", b"dave"
_PASS, _FAIL = 0, 0


def check(name, cond, detail=""):
    global _PASS, _FAIL
    if cond:
        _PASS += 1
        print("  \u2713 " + name)
    else:
        _FAIL += 1
        print("  \u2717 " + name + (("\n      " + str(detail)) if detail else ""))


def us(c, a):
    return [u for u in c.utxos.values()
            if bytes(u.addr) == a and c._is_local(u)]


def amt(c, a):
    return sum(int(u.amount) for u in us(c, a))


def mine(c, txs):
    with c._lock:
        return c._pack_block(list(txs), None)


def fresh(tmp, tag):
    c = TO.make_chain(os.path.join(tmp, tag))
    TO.seed(c, [(A, 1000)])
    return c, derive_user_priv(c.user_master, "alice")


def case_ok(tmp):
    print("\n[1] the whole batch succeeds: 3 txs, no pair, 1 coin each at the end of the block")
    c, p = fresh(tmp, "c1")
    r = c.transfer_batch(p, A, [{"addr": B, "amount": 300}, {"addr": Cc, "amount": 200}, {"addr": D, "amount": 150}], "batch")
    check("count=3 / mode=batch", r.get("count") == 3 and r.get("mode") == "batch", r)
    check("all 3 txs are in the mempool", len(c.mempool) == 3, len(c.mempool))
    check("**no pair was registered**", not c._tx_group_of, dict(c._tx_group_of))
    check("no group_need was set", not c._tx_group_need, dict(c._tx_group_need))
    pool = list(c.mempool)
    blk = mine(c, pool)
    c.mempool = []
    check("block produced", blk is not None)
    check("3 txs in the block", blk is not None and len(blk.txs) == 3,
          len(blk.txs) if blk else None)
    for a, n in ((B, 300), (Cc, 200), (D, 150), (A, 350)):
        check("balance %s in 1 coin" % (n,), amt(c, a) == n and len(us(c, a)) == 1,
              (amt(c, a), len(us(c, a))))
    check("total supply conserved", sum(int(u.amount) for u in c.utxos.values()) == 1000)


def case_atomic_fail(tmp):
    print("\n[2] atomic failure: the 2nd tx is illegal => the whole batch rolls back and nothing is left in the pool")
    c, p = fresh(tmp, "c2")
    before = dict(c.utxos)
    try:
        c.transfer_batch(p, A, [{"addr": B, "amount": 100}, {"addr": A, "amount": 100}], "bad")
        check("it should raise ChainError", False, "* it was accepted anyway")
    except ChainError as e:
        check("it raises SELF_TRANSFER", e.code == "SELF_TRANSFER", e.code)
    check("**mempool is still 0 (full rollback)**", len(c.mempool) == 0, len(c.mempool))
    check("**the ledger UTXO keys are unchanged**", set(c.utxos) == set(before),
          (len(c.utxos), len(before)))
    check("alice still has 1000 in 1 coin", amt(c, A) == 1000 and len(us(c, A)) == 1)
    check("bob has no UTXO at all", not us(c, B))
    check("no pair was registered", not c._tx_group_of)
    check("the pending keys are untouched", not c.xout_pending and not c.xin_pending)


def case_insufficient(tmp):
    print("\n[3] the total exceeds the balance => rejected by the pre-check with no side effects")
    c, p = fresh(tmp, "c3")
    try:
        c.transfer_batch(p, A, [{"addr": B, "amount": 600}, {"addr": Cc, "amount": 600}], "over")
        check("it should raise ChainError", False, "* it was accepted anyway")
    except ChainError as e:
        check("it raises INSUFFICIENT", e.code == "INSUFFICIENT", e.code)
    check("mempool is still 0", len(c.mempool) == 0)
    check("alice still has 1000", amt(c, A) == 1000)


def case_repeat_recipient(tmp):
    print("\n[4] a repeated payee => the closed loop converges to 1 coin by the end of the block (no pair)")
    c, p = fresh(tmp, "c4")
    r = c.transfer_batch(p, A, [{"addr": B, "amount": 100}, {"addr": B, "amount": 50}], "repeat")
    check("count=2", r.get("count") == 2, r)
    check("the 2nd tx has shape=1in/2out (its old UTXO is an earlier output in the same block)",
          r["txs"][1]["shape"] == "1in/2out", r["txs"][1]["shape"])
    pool = list(c.mempool)
    blk = mine(c, pool)
    c.mempool = []
    check("block produced", blk is not None)
    check("bob holds one coin of 150", amt(c, B) == 150 and len(us(c, B)) == 1,
          (amt(c, B), len(us(c, B))))
    check("no pair", not c._tx_group_of)


def case_cross_block(tmp):
    print("\n[5] a batch may span blocks: the 1st tx in one block, the last 2 in the next")
    c, p = fresh(tmp, "c5")
    c.transfer_batch(p, A, [{"addr": B, "amount": 300}, {"addr": Cc, "amount": 200}, {"addr": D, "amount": 150}], "cross")
    pool = list(c.mempool)
    c.mempool = pool[:1]
    b1 = mine(c, c.mempool)
    c.mempool = []
    check("the 1st block carries exactly 1 tx", b1 is not None and len(b1.txs) == 1,
          len(b1.txs) if b1 else None)
    c.mempool = pool[1:]
    b2 = mine(c, c.mempool)
    c.mempool = []
    check("the 2nd block carries the last 2 txs", b2 is not None and len(b2.txs) == 2,
          len(b2.txs) if b2 else None)
    for a, n in ((B, 300), (Cc, 200), (D, 150), (A, 350)):
        check("after spanning blocks the balance is %s in 1 coin" % (n,),
              amt(c, a) == n and len(us(c, a)) == 1, (amt(c, a), len(us(c, a))))
    check("no pair", not c._tx_group_of)


def case_free_input_preferred(tmp):
    print("\n[6] with an idle UTXO around, the pool-held one must not be picked (regression for the fix)")
    from model import Transaction, TxIn, TxOut, UTXO
    c, p = fresh(tmp, "c6")
    for k in [k for k, v in c.utxos.items() if bytes(v.addr) == A]:
        c.utxos.pop(k)
    big = UTXO(c.chain_id, bytes.fromhex("11" * 32), 0, 600, A, c.chain_id,
               slot=c.next_idx)
    c.next_idx += 1
    small = UTXO(c.chain_id, bytes.fromhex("22" * 32), 0, 400, A, c.chain_id,
                 slot=c.next_idx)
    c.next_idx += 1
    c.utxos[big.key()] = big
    c.utxos[small.key()] = small
    c.mempool.append(Transaction(
        [TxIn(big.txid, 0, c.chain_id, A)], [TxOut(600, B, c.chain_id)],
        "occupy", None, chain_id=c.chain_id, ts=1))

    r = c.transfer(p, A, B, 100)
    made = c.mempool[-1]
    check("a transfer still works while an idle coin exists (no more false conflicts)", r.get("ok") is True, r)
    check("* it spends the idle coin (400), not the pool-held 600",
          made.inputs[0].ref_txid == small.txid,
          made.inputs[0].ref_txid.hex()[:16])
    check("shape 1in/2out", r.get("shape") == "1in/2out", r.get("shape"))

    try:
        c.transfer(p, A, B, 50, ref=big.txid.hex())
        check("a ref to a pool-held UTXO should fail", False, "it succeeded anyway")
    except ChainError as e:
        check("a ref to a pool-held UTXO => MEMPOOL_CONFLICT",
              e.code == "MEMPOOL_CONFLICT", e.code)


def case_consolidate_not_blocking(tmp):
    print("\n[7] a pending consolidation must not block a batch (the housekeeping tx steps aside)")
    from model import Transaction, TxIn, TxOut
    c, p = fresh(tmp, "c7")
    u0 = us(c, A)[0]
    c.mempool.append(Transaction(
        [TxIn(u0.txid, u0.index, c.chain_id, A)],
        [TxOut(int(u0.amount), A, c.chain_id)],
        f"consolidate:{A.decode()}", None, chain_id=c.chain_id, ts=1))
    check("premise: one consolidation in the pool holds a ledger UTXO", len(c.mempool) == 1,
          [t.remark for t in c.mempool])

    r = c.transfer_batch(p, A, [{"addr": B, "amount": 100},
                                {"addr": Cc, "amount": 50}], "batch")
    check("a batch is still accepted while the consolidation is queued (not MEMPOOL_CONFLICT)",
          r.get("ok") is True, r)
    check("both txs are in the pool and the consolidation was withdrawn",
          len(c.mempool) == 2 and all(
              not str(t.remark).startswith("consolidate:") for t in c.mempool),
          [t.remark for t in c.mempool])

    blk = mine(c, c.mempool)
    check("block produced with 2 txs", blk is not None and len(blk.txs) == 2,
          len(blk.txs) if blk else None)
    check("at the end of the block alice 850 / bob 100 / carol 50, 1 coin each",
          amt(c, A) == 850 and len(us(c, A)) == 1
          and amt(c, B) == 100 and len(us(c, B)) == 1
          and amt(c, Cc) == 50 and len(us(c, Cc)) == 1,
          (amt(c, A), amt(c, B), amt(c, Cc)))
    check("total supply conserved", sum(int(u.amount) for u in c.utxos.values()) == 1000)


def main():
    tmp = tempfile.mkdtemp(prefix="batch_")
    try:
        case_ok(tmp)
        case_atomic_fail(tmp)
        case_insufficient(tmp)
        case_repeat_recipient(tmp)
        case_cross_block(tmp)
        case_free_input_preferred(tmp)
        case_consolidate_not_blocking(tmp)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    print("\n== result: %d passed / %d failed ==" % (_PASS, _FAIL))
    return 1 if _FAIL else 0


if __name__ == "__main__":
    sys.exit(main())
