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
from chain import ChainError, derive_user_priv
from model import Transaction, TxIn, TxOut, recipient_to_json

A, B = b"alice", b"bob"
_PASS, _FAIL = 0, 0


def check(name, cond, detail=""):
    global _PASS, _FAIL
    if cond:
        _PASS += 1
        print(f"  \u2713 {name}")
    else:
        _FAIL += 1
        print(f"  \u2717 {name}" + (f"\n      {detail}" if detail else ""))


def expect(fn, code, name):
    try:
        fn()
        check(name, False, "* it was accepted anyway")
    except ChainError as e:
        check(name, e.code == code, f"code={e.code}, expected {code}: {e}")
    except Exception as e:
        check(name, False, f"{type(e).__name__}: {e}")


def utxos_of(c, pub):
    return sorted((u for u in c.utxos.values()
                   if bytes(u.addr) == bytes(pub) and c._is_local(u)),
                  key=lambda u: (int(u.amount), u.txid.hex()))


def sign_plan(plan, priv):
    _cc = Transaction.from_json(plan["cco"]["tx"])
    _cc.inputs[0].sign(priv, _cc)
    return (plan["split"]["tx"] if "split" in plan else None,
            plan["cco"]["tx"], _cc.inputs[0].permit.hex())


def case_pair(tmp):
    print("\n[1] partial export => mode=pair, the split outputs [600, 400]")
    c = TO.make_chain(os.path.join(tmp, "c1"))
    TO.seed(c, [(A, 1000)])
    _priv = derive_user_priv(c.user_master, "alice")

    plan = c.build_cco_plan("alice", 600, "x2")
    check("mode=pair", plan.get("mode") == "pair", plan.get("mode"))
    check("two txs come back and only the cco needs a signature",
          "split" in plan and "cco" in plan
          and plan["split"]["payload"] is None
          and len(plan["cco"]["payload"]) == 128)
    _sp = Transaction.from_json(plan["split"]["tx"])
    check("the split is 1in/2out and **unsigned**",
          len(_sp.inputs) == 1 and len(_sp.outputs) == 2
          and not _sp.inputs[0].permit and _sp.inputs[0].decl is None,
          f"{len(_sp.inputs)}in/{len(_sp.outputs)}out")
    check("both split outputs return to alice",
          all(recipient_to_json(o.addr) == "alice" for o in _sp.outputs),
          [recipient_to_json(o.addr) for o in _sp.outputs])
    check("split amounts = 600 + 400", [int(o.amount) for o in _sp.outputs] == [600, 400],
          [int(o.amount) for o in _sp.outputs])
    check("the cco is 1in/1out, dst=x2, amount 600",
          len(_sp.inputs) == 1 and len(plan["cco"]["tx"]["out"]) == 1
          and Transaction.from_json(plan["cco"]["tx"]).outputs[0].dst == "x2"
          and int(Transaction.from_json(plan["cco"]["tx"]).outputs[0].amount) == 600)
    _cc = Transaction.from_json(plan["cco"]["tx"])
    check("the cco input references split out[0]",
          _cc.inputs[0].ref_txid == _sp.txid and int(_cc.inputs[0].index) == 0,
          f"ref={_cc.inputs[0].ref_txid.hex()[:12]} idx={_cc.inputs[0].index}"
          f" vs split={_sp.txid.hex()[:12]}")

    print("\n[2] the user signs both txs => they enter the pool as a pair")
    _sj, _cj, _s = sign_plan(plan, _priv)
    r = c.submit_cco_plan(_sj, _cj, _s, pair_id=plan["pair_id"])
    check("admission returns pair_id", r.get("pair_id") == plan["pair_id"], r)
    check("2 txs in the mempool", len(c.mempool) == 2, len(c.mempool))
    check("both txs are registered as a pair",
          all(c._tx_group_of.get(t.txid.hex()) == plan["pair_id"] for t in c.mempool),
          c._tx_group_of)

    print("\n[3] block: the split precedes the cco in the same block; alice ends with 1 coin of 400")
    blk = c.pack_block()
    check("a block was produced", blk is not None)
    _rm = [str(getattr(t, "remark", "")) for t in blk.txs]
    check("exactly 2 txs in the block (no closed-loop tx appended)", len(blk.txs) == 2, _rm)
    check("the split comes before the cco",
          len(_rm) == 2 and _rm[0].startswith("cco-split:")
          and _rm[1].startswith("cco-out:"), _rm)
    _ua = utxos_of(c, A)
    check("alice holds exactly 1 coin at the end of the block", len(_ua) == 1, [int(u.amount) for u in _ua])
    check("balance 400", len(_ua) == 1 and int(_ua[0].amount) == 400,
          [int(u.amount) for u in _ua])
    check("the pair registration is cleaned up", not c._tx_group_of, c._tx_group_of)


def case_single(tmp):
    print("\n[4] full export => mode=single (a single 1in/1out)")
    c = TO.make_chain(os.path.join(tmp, "c4"))
    TO.seed(c, [(A, 1000)])
    _priv = derive_user_priv(c.user_master, "alice")
    plan = c.build_cco_plan("alice", 1000, "x2")
    check("mode=single", plan.get("mode") == "single", plan.get("mode"))
    check("only the cco, no split", "split" not in plan and "cco" in plan)
    _sj, _cj, _s = sign_plan(plan, _priv)
    c.submit_cco_plan(_sj, _cj, _s, pair_id=plan["pair_id"])
    check("1 tx in the mempool", len(c.mempool) == 1, len(c.mempool))
    blk = c.pack_block()
    check("1 tx in the block with no closed-loop noise", blk is not None and len(blk.txs) == 1,
          [str(getattr(t, "remark", "")) for t in (blk.txs if blk else [])])
    check("alice has no UTXO at the end of the block (full export)", not utxos_of(c, A),
          [int(u.amount) for u in utxos_of(c, A)])


def case_reject(tmp):
    print("\n[5] exporting too much => INSUFFICIENT")
    c = TO.make_chain(os.path.join(tmp, "c5"))
    TO.seed(c, [(A, 1000)])
    expect(lambda: c.build_cco_plan("alice", 1200, "x2"),
           "INSUFFICIENT", "export 1200 > balance 1000 => INSUFFICIENT")

    print("\n[6] submitting the split alone => BARE_SINGLE (a signature-free split is only allowed through the paired entry)")
    plan = c.build_cco_plan("alice", 600, "x2")
    _sp = Transaction.from_json(plan["split"]["tx"])
    expect(lambda: c._submit(_sp), "BARE_SINGLE",
           "a standalone self 1->2 => BARE_SINGLE (a single local bare input, not the paired entry)")


def case_half_pair(tmp):
    print("\n[7] an incomplete package is dropped as a whole (no stragglers)")
    c = TO.make_chain(os.path.join(tmp, "c7"))
    TO.seed(c, [(A, 1000)])
    _priv = derive_user_priv(c.user_master, "alice")
    plan = c.build_cco_plan("alice", 600, "x2")
    _sj, _cj, _s = sign_plan(plan, _priv)
    c.submit_cco_plan(_sj, _cj, _s, pair_id=plan["pair_id"])
    check("2 txs in the pool", len(c.mempool) == 2, len(c.mempool))
    _full = c._group_paired_txs(list(c.mempool))
    check("complete package: both txs present and the split first",
          len(_full) == 2
          and str(getattr(_full[0], "remark", "")).startswith("cco-split:")
          and str(getattr(_full[1], "remark", "")).startswith("cco-out:"),
          [str(getattr(t, "remark", "")) for t in _full])
    _cco_tx = Transaction.from_json(plan["cco"]["tx"])
    c.mempool = [t for t in c.mempool if t.txid != _cco_tx.txid]
    check("the cco was removed, leaving only the split", len(c.mempool) == 1,
          [str(getattr(t, "remark", "")) for t in c.mempool])
    _half = c._group_paired_txs(list(c.mempool))
    check("a missing tx => the whole group is dropped, no orphan split", not _half,
          [str(getattr(t, "remark", "")) for t in _half])
    check("the split stays in the pool waiting for its cco",
          any(str(getattr(t, "remark", "")).startswith("cco-split:")
              for t in c.mempool),
          [str(getattr(t, "remark", "")) for t in c.mempool])


def case_priv(tmp):
    print("\n[8] custodial signing: injecting priv => straight into the pool")
    c = TO.make_chain(os.path.join(tmp, "c8"))
    TO.seed(c, [(A, 1000)])
    _priv = derive_user_priv(c.user_master, "alice")
    r = c.build_cco_plan("alice", 600, "x2", priv=_priv)
    check("returns mode=pair and is already in the pool", r.get("mode") == "pair" and r.get("ok"),
          r)
    check("2 txs in the mempool", len(c.mempool) == 2, len(c.mempool))
    blk = c.pack_block()
    check("the block carries 2 txs and ends with 1 coin of 400",
          blk is not None and len(blk.txs) == 2 and len(utxos_of(c, A)) == 1
          and int(utxos_of(c, A)[0].amount) == 400,
          [int(u.amount) for u in utxos_of(c, A)])


def main():
    tmp = tempfile.mkdtemp(prefix="cco_split_")
    try:
        case_pair(tmp)
        case_single(tmp)
        case_reject(tmp)
        case_half_pair(tmp)
        case_priv(tmp)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    print(f"\n== result: {_PASS} passed / {_FAIL} failed ==")
    return 1 if _FAIL else 0


if __name__ == "__main__":
    sys.exit(main())
