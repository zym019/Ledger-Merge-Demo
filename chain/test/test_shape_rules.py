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

import transfer_test as T
import test_offline_only as TO
from chain import ChainError, XChain, derive_user_priv
from model import Transaction, TxIn, TxOut, recipient_to_json

_PASS, _FAIL = 0, 0


def check(name, cond, detail=""):
    global _PASS, _FAIL
    if cond:
        _PASS += 1
        print(f"  ✓ {name}")
    else:
        _FAIL += 1
        print(f"  ✗ {name}" + (f"\n      {detail}" if detail else ""))


def phase_shape(tmp):
    cfg, _ = T.build_config(tmp, T._free_port())
    chain = XChain(cfg, cfg["chain_cfg"], log=lambda *_a: None)
    A, B, Cc = b"alice", b"bob", b"carol"
    a_priv = derive_user_priv(chain.user_master, "alice")
    b_priv = derive_user_priv(chain.user_master, "bob")

    T.seed(chain, [(A, 1700), (B, 800), (Cc, 500)])
    ua = T.utxos_of(chain, A)[0]
    ub = T.utxos_of(chain, B)[0]
    uc = T.utxos_of(chain, Cc)[0]
    check("seed ready: alice 1700 / bob 800 / carol 500 (1 coin each)",
          [u.amount for u in T.utxos_of(chain, A)] == [1700]
          and [u.amount for u in T.utxos_of(chain, B)] == [800]
          and [u.amount for u in T.utxos_of(chain, Cc)] == [500])

    def make(ins, outs, remark="shape"):
        return Transaction(list(ins), list(outs), remark, None,
                           chain_id=chain.chain_id, ts=int(time.time() * 1000))

    def reset():
        chain.mempool.clear()
        chain.mempool_since = None
        chain.xout_pending.clear()
        chain.xin_pending.clear()

    def expect_reject(name, tx, code):
        try:
            chain._submit(tx)
        except ChainError as e:
            check(f"{name} => {code}", e.code == code, f"actual {e.code}: {e}")
        else:
            check(f"{name} => {code}", False, "it was accepted anyway (the shape gate missed it)")
        finally:
            reset()

    print("\n== A. shape gate: slot order / count ==")
    t1 = make([TxIn(ub.txid, ub.index, chain.chain_id, B),
               TxIn(ua.txid, ua.index, chain.chain_id, A)],
              [TxOut(500, Cc, chain.chain_id), TxOut(2000, A, chain.chain_id)])
    t1.inputs[1].sign(a_priv, t1)
    expect_reject("in[0] is a bare input while the signed input sits in in[1]", t1, "SHAPE_INPUT_ORDER")

    t2 = make([TxIn(ua.txid, ua.index, chain.chain_id, A),
               TxIn(ub.txid, ub.index, chain.chain_id, B)],
              [TxOut(500, Cc, chain.chain_id), TxOut(2000, A, chain.chain_id)])
    t2.inputs[0].sign(a_priv, t2)
    t2.inputs[1].sign(b_priv, t2)
    expect_reject("in[1] carries a whole-tx signature (permit non-empty)", t2, "SHAPE_BARE_ONLY")

    for _tag, _ins, _outs in (
            ("3 inputs", [TxIn(ua.txid, ua.index, chain.chain_id, A),
                          TxIn(ub.txid, ub.index, chain.chain_id, B),
                          TxIn(uc.txid, uc.index, chain.chain_id, Cc)],
             [TxOut(3000, B, chain.chain_id)]),
            ("3 local outputs", [TxIn(ua.txid, ua.index, chain.chain_id, A)],
             [TxOut(500, B, chain.chain_id), TxOut(500, Cc, chain.chain_id),
              TxOut(700, A, chain.chain_id)])):
        try:
            make(_ins, _outs)
        except ValueError as e:
            check(f"{_tag} rejected already at the txid layout layer (the SHAPE_INPUTS/SHAPE_OUTPUTS pre-check)",
                  "shape out of bounds" in str(e), str(e)[:80])
        else:
            check(f"{_tag} rejected already at the txid layout layer (the SHAPE_INPUTS/SHAPE_OUTPUTS pre-check)",
                  False, "it was constructed anyway")

    t4 = make([TxIn(ua.txid, ua.index, chain.chain_id, A),
               TxIn(ub.txid, ub.index, chain.chain_id, B)],
              [TxOut(2500, A, chain.chain_id)])
    t4.inputs[0].sign(a_priv, t4)
    expect_reject("out[0] is the sender itself", t4, "SELF_DECLARE")

    print("\n== B. address binding: in[1] <-> out[0], out[1] <-> in[0] ==")
    t5 = make([TxIn(ua.txid, ua.index, chain.chain_id, A),
               TxIn(ub.txid, ub.index, chain.chain_id, B)],
              [TxOut(500, Cc, chain.chain_id), TxOut(2000, A, chain.chain_id)])
    t5.inputs[0].sign(a_priv, t5)
    expect_reject("in[1].addr(bob) != out[0].addr(carol)", t5, "BARE_NOT_RECIPIENT")

    t6 = make([TxIn(ua.txid, ua.index, chain.chain_id, A),
               TxIn(ub.txid, ub.index, chain.chain_id, B)],
              [TxOut(2300, B, chain.chain_id), TxOut(200, Cc, chain.chain_id)])
    t6.inputs[0].sign(a_priv, t6)
    expect_reject("out[1].addr(carol) != in[0].addr(alice)", t6, "CHANGE_NOT_SENDER")

    print("\n== C. declaration-free shapes: credit slot / change / bare input / identity refresh ==")
    t7 = make([TxIn(ua.txid, ua.index, chain.chain_id, A)],
              [TxOut(1000, B, chain.chain_id), TxOut(700, A, chain.chain_id)])
    t7.inputs[0].sign(a_priv, t7)
    expect_reject("bob already holds a UTXO but it is not merged into in[1]", t7, "MUST_CREDIT_RECIPIENT")

    t8 = make([TxIn(ua.txid, ua.index, chain.chain_id, A),
               TxIn(ub.txid, ub.index, chain.chain_id, B)],
              [TxOut(2500, B, chain.chain_id), TxOut(0, A, chain.chain_id)])
    t8.inputs[0].sign(a_priv, t8)
    expect_reject("out[1] with amount 0 (the output should not be created at all)", t8, "CHANGE_ZERO")

    t9 = make([TxIn(ua.txid, ua.index, chain.chain_id, A),
               TxIn(ub.txid, ub.index, chain.chain_id, B)],
              [TxOut(800, B, chain.chain_id), TxOut(1700, A, chain.chain_id)])
    t9.inputs[0].sign(a_priv, t9)
    expect_reject("send amount 0 (change would equal the whole input)", t9, "BAD_AMOUNT")

    t10 = make([TxIn(ub.txid, ub.index, chain.chain_id, B)],
               [TxOut(800, B, chain.chain_id)])
    expect_reject("a single local bare input (no declaration, no signature)", t10, "BARE_SINGLE")

    t11 = make([TxIn(ub.txid, ub.index, chain.chain_id, B),
                TxIn(uc.txid, uc.index, chain.chain_id, Cc)],
               [TxOut(1300, B, chain.chain_id)])
    expect_reject("bare inputs from mixed owners (bob + carol)", t11, "BARE_MIXED_OWNER")

    t12 = make([TxIn(ua.txid, ua.index, chain.chain_id, A)],
               [TxOut(1700, A, chain.chain_id)])
    t12.inputs[0].sign(a_priv, t12)
    expect_reject("1in/1out same account same amount (only the txid changes)", t12, "IDENTITY_REFRESH")

    print("\n== E. positive case: accepted only when both shape and binding of 2in/2out hold ==")
    r = chain.transfer(a_priv, A, Cc, 700, "a2c-700")
    tx = chain.mempool[-1]
    check("accepted and shape = 2in/2out", r.get("shape") == "2in/2out", str(r.get("shape")))
    check("in[0] is alice's whole-tx signature (64B), in[1] is carol's bare input",
          len(tx.inputs[0].permit) == 64 and tx.inputs[0].decl is None
          and tx.inputs[1].decl is None and tx.inputs[1].permit == b"",
          str([i.to_json() for i in tx.inputs]))
    check("in[1].addr == carol == out[0].addr (binding holds)",
          bytes(chain.utxos[tx.inputs[1].key].addr) == Cc
          and bytes(tx.outputs[0].addr) == Cc,
          recipient_to_json(bytes(tx.outputs[0].addr)))
    check("out[0] = carol 1200 (500 + 700), out[1] = alice change 1000",
          [(int(o.amount), recipient_to_json(bytes(o.addr))) for o in tx.outputs]
          == [(1200, recipient_to_json(Cc)), (1000, recipient_to_json(A))],
          str([(int(o.amount), recipient_to_json(bytes(o.addr))) for o in tx.outputs]))
    chain.pack_block()
    check("after the block alice 1000 / carol 1200 (1 coin each)",
          [u.amount for u in T.utxos_of(chain, A)] == [1000]
          and [u.amount for u in T.utxos_of(chain, Cc)] == [1200])


def phase_decl(tmp):
    print("\n== D. declaration alignment: declaration <-> input <-> output must agree in three places ==")
    import identity_bls as IB

    kid1 = f"alice~20270501~90-{IB.default_key_expiry(3650)}"
    kid2 = f"alice~20271001~90-{IB.default_key_expiry(3650)}"
    oc = TO.make_chain(os.path.join(tmp, "off"), accounts={
        "alice~20270501~90": {"main": "alice", "expiry_height": 10 ** 6, "key_id": kid1},
        "alice~20271001~90": {"main": "alice", "expiry_height": 10 ** 6, "key_id": kid2},
    })
    OB1, OB2 = b"alice~20270501~90", b"alice~20271001~90"
    A, B, Cc, D = b"alice", b"bob", b"carol", b"dave"
    TO.seed(oc, [(A, 1000), (B, 500), (Cc, 500), (OB1, 300), (OB2, 300)])
    u1 = TO.utxos_of(oc, OB1)[0]
    u2 = TO.utxos_of(oc, OB2)[0]
    ub = TO.utxos_of(oc, B)[0]
    uc = TO.utxos_of(oc, Cc)[0]
    ua = TO.utxos_of(oc, A)[0]

    def decl_in(u, to, amount, remark="", strip_sig=False):
        it = oc._decl_item(u, to, amount, 0, remark=remark, offline=True)
        ti = TxIn(u.txid, u.index, oc.chain_id, u.addr)
        ti.decl = {"addr": bytes(to), "amount": int(amount),
                   "remark": str(remark or ""), "offline": True,
                   "nonce": bytes.fromhex(it["nonce"]),
                   "from_id": it["from_id"], "b_id": it["b_id"],
                   "b_ts": int(it["b_ts"]),
                   "b_sig": bytes.fromhex(it["b_sig"])}
        ti.permit = b"" if strip_sig else it["signature"]
        return ti

    def make(ins, outs, remark=""):
        return Transaction(list(ins), list(outs), remark, None,
                           chain_id=oc.chain_id, ts=int(time.time() * 1000))

    def expect_reject(name, tx, code):
        try:
            oc._submit(tx)
        except ChainError as e:
            check(f"{name} => {code}", e.code == code, f"actual {e.code}: {e}")
        else:
            check(f"{name} => {code}", False, "it was accepted anyway")
        finally:
            oc.mempool.clear()
            oc.mempool_since = None

    _t = make([decl_in(u1, B, 100), TxIn(ub.txid, ub.index, oc.chain_id, B)],
              [TxOut(600, B, oc.chain_id), TxOut(200, OB1, oc.chain_id)])
    try:
        oc._submit(_t)
        check("D0 baseline: a legal offline ticket (1in/2out, merging bob's old UTXO automatically) is accepted", True)
    except ChainError as e:
        check("D0 baseline: a legal offline ticket (1in/2out, merging bob's old UTXO automatically) is accepted", False,
              f"{e.code}: {e}")
    oc.mempool.clear()
    oc.mempool_since = None

    _t = make([decl_in(u1, B, 100), TxIn(uc.txid, uc.index, oc.chain_id, Cc)],
              [TxOut(600, Cc, oc.chain_id), TxOut(200, OB1, oc.chain_id)])
    expect_reject("declared to(bob) != in[1]/out[0](carol)", _t, "DECL_TO_MISMATCH")

    _t = make([decl_in(u1, B, 100)],
              [TxOut(100, D, oc.chain_id), TxOut(200, OB1, oc.chain_id)])
    expect_reject("declared to(bob) != out[0](dave)", _t, "DECL_OUTPUT_MISMATCH")

    _t = make([decl_in(u1, B, 100), TxIn(ub.txid, ub.index, oc.chain_id, B)],
              [TxOut(650, B, oc.chain_id), TxOut(150, OB1, oc.chain_id)])
    expect_reject("declared amount 100 != actual 150", _t, "DECL_AMOUNT")

    _t = make([decl_in(u1, B, 100, remark="order-1"),
               TxIn(ub.txid, ub.index, oc.chain_id, B)],
              [TxOut(600, B, oc.chain_id), TxOut(200, OB1, oc.chain_id)],
              remark="order-2")
    expect_reject("tx remark != declared remark", _t, "REMARK_MISMATCH")

    _t = make([decl_in(u1, B, 100), decl_in(u2, B, 100)],
              [TxOut(600, B, oc.chain_id)])
    expect_reject("two declarations in one tx", _t, "MULTI_DECLARE")

    _t = make([decl_in(u1, B, 100), TxIn(ua.txid, ua.index, oc.chain_id, A)],
              [TxOut(100, B, oc.chain_id), TxOut(1200, A, oc.chain_id)])
    _t.inputs[1].sign(derive_user_priv(oc.user_master, "alice"), _t)
    expect_reject("declaration mixed with a whole-tx signature", _t, "MIXED_PERMIT")

    _t = make([decl_in(u1, B, 300)], [TxOut(300, B, "x2")])
    expect_reject("declaration plus a cross-chain output (dst=x2)", _t, "DECL_CROSS")

    _t = make([decl_in(u1, B, 100, strip_sig=True),
               TxIn(ub.txid, ub.index, oc.chain_id, B)],
              [TxOut(600, B, oc.chain_id), TxOut(200, OB1, oc.chain_id)])
    expect_reject("declaration without a signature", _t, "PERMIT_MISSING")


def phase_limits(tmp):
    print("\n== F. base invariants and offline ticket limits ==")
    import identity_bls as IB

    kid1 = f"alice~20270501~90-{IB.default_key_expiry(3650)}"
    acc = {"alice~20270501~90": {"main": "alice", "expiry_height": 10 ** 6, "key_id": kid1}}
    OB1, A, B, D = b"alice~20270501~90", b"alice", b"bob", b"dave"

    def expect_raise(fn, code, name):
        try:
            fn()
        except ChainError as e:
            check(f"{name} => {code}", e.code == code, f"actual {e.code}: {e}")
        else:
            check(f"{name} => {code}", False, "it was accepted anyway")

    c1 = TO.make_chain(os.path.join(tmp, "lim1"), accounts=acc)
    TO.seed(c1, [(A, 1700)])
    ua = TO.utxos_of(c1, A)[0]
    _tx = Transaction([TxIn(ua.txid, ua.index, c1.chain_id, A)],
                      [TxOut(1600, D, c1.chain_id)], "", None,
                      chain_id=c1.chain_id, ts=int(time.time() * 1000))
    _tx.inputs[0].sign(derive_user_priv(c1.user_master, "alice"), _tx)
    expect_raise(lambda: c1._submit(_tx), "DECL_OUTPUT_MISMATCH",
                 "1in/1out short by 100 (the shape gate checks exact amounts before conservation)")

    c2 = TO.make_chain(os.path.join(tmp, "lim2"), accounts=acc)
    TO.seed(c2, [(OB1, 300), (B, 500)])
    u1 = TO.utxos_of(c2, OB1)[0]
    ub2 = TO.utxos_of(c2, B)[0]
    it = c2._decl_item(u1, B, 100, 0, offline=True)
    ti = TxIn(u1.txid, u1.index, c2.chain_id, u1.addr)
    ti.decl = {"addr": B, "amount": 100, "remark": "", "offline": True,
               "nonce": bytes.fromhex(it["nonce"]), "from_id": it["from_id"],
               "b_id": it["b_id"], "b_ts": int(it["b_ts"]), "b_sig": b""}
    ti.permit = it["signature"]
    _tx = Transaction([ti, TxIn(ub2.txid, ub2.index, c2.chain_id, B)],
                      [TxOut(600, B, c2.chain_id), TxOut(200, OB1, c2.chain_id)],
                      "", None, chain_id=c2.chain_id,
                      ts=int(time.time() * 1000))
    expect_raise(lambda: c2._submit(_tx), "DECL_QUOTE_MISSING", "offline ticket without sigma_B")

    c3 = TO.make_chain(os.path.join(tmp, "lim3"), accounts=acc,
                       offline_max_amount=50)
    TO.seed(c3, [(OB1, 300)])
    u3 = TO.utxos_of(c3, OB1)[0]
    expect_raise(lambda: c3._decl_item(u3, B, 100, 0, offline=True),
                 "DECL_AMOUNT_CAP", "face value 100 > offline_max_amount 50")

    c4 = TO.make_chain(os.path.join(tmp, "lim4"), accounts=acc,
                       offline_min_balance=10 ** 9)
    TO.seed(c4, [(OB1, 300)])
    u4 = TO.utxos_of(c4, OB1)[0]
    expect_raise(lambda: c4._decl_item(u4, B, 100, 0, offline=True),
                 "DECL_KEY_BALANCE", "pool balance 300 < offline_min_balance 1e9")

    c5 = TO.make_chain(os.path.join(tmp, "lim5"), accounts=acc,
                       offline_daily_limit=1)
    TO.seed(c5, [(OB1, 300)])
    u5 = TO.utxos_of(c5, OB1)[0]
    c5._decl_item(u5, B, 100, 0, offline=True)
    expect_raise(lambda: c5._decl_item(u5, B, 100, 0, offline=True),
                 "DECL_KEY_QUOTA", "a second ticket on the same UTC day (limit=1)")

    c6 = TO.make_chain(os.path.join(tmp, "lim6"), accounts=acc)
    TO.seed(c6, [(A, 1700)])
    ua6 = TO.utxos_of(c6, A)[0]
    _ok = Transaction([TxIn(ua6.txid, ua6.index, c6.chain_id, A)],
                      [TxOut(1700, D, c6.chain_id)], "spend-1", None,
                      chain_id=c6.chain_id, ts=int(time.time() * 1000))
    _ok.inputs[0].sign(derive_user_priv(c6.user_master, "alice"), _ok)
    c6._submit(_ok)

    def _dbl():
        t = Transaction([TxIn(ua6.txid, ua6.index, c6.chain_id, A)],
                        [TxOut(1500, D, c6.chain_id), TxOut(200, A, c6.chain_id)],
                        "spend-2", None, chain_id=c6.chain_id,
                        ts=int(time.time() * 1000))
        t.inputs[0].sign(derive_user_priv(c6.user_master, "alice"), t)
        c6._submit(t)

    expect_raise(_dbl, "MEMPOOL_CONFLICT", "a second tx on the same UTXO (mempool phase)")
    c6.pack_block()
    expect_raise(_dbl, "UTXO_SPENT", "a second tx on the same UTXO (after the block)")


def main():
    tmp = tempfile.mkdtemp(prefix="shape_rules_")
    try:
        phase_shape(tmp)
        phase_decl(tmp)
        phase_limits(tmp)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    print(f"\n== result: {_PASS} passed / {_FAIL} failed ==")
    return 1 if _FAIL else 0


if __name__ == "__main__":
    sys.exit(main())
