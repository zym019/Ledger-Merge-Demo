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

import chain as CH
import test_offline_only as TO
from chain import ChainError, derive_user_priv
from model import Transaction, TxIn, TxOut
from zkcore import step_xaddr as SXA

A, B = b"alice", b"bob"
_PASS, _FAIL = 0, 0


def check(name, cond, detail=""):
    global _PASS, _FAIL
    if cond:
        _PASS += 1
        print("  \u2713 " + name)
    else:
        _FAIL += 1
        print("  \u2717 " + name + (("\n      " + str(detail)) if detail else ""))


def expect_code(fn, code, name):
    try:
        fn()
        check(name, False, "[*] it was allowed anyway")
    except ChainError as e:
        check(name, e.code == code, f"code={e.code}, expected {code}: {e}")
    except Exception as e:
        check(name, False, f"{type(e).__name__}: {e}")


def main():
    tmp = tempfile.mkdtemp(prefix="guard_")
    try:
        c = TO.make_chain(os.path.join(tmp, "c"))
        TO.seed(c, [(A, 1000)])
        _priv = derive_user_priv(c.user_master, "alice")

        print("\n[1] SPLIT_SIGNED: a self-split that funds a CCO carries a signature => rejected")
        plan = c.build_cco_plan("alice", 600, "x2")
        _sp = Transaction.from_json(plan["split"]["tx"])
        check("the split tx is signature-free to begin with", not _sp.inputs[0].permit,
              _sp.inputs[0].permit)
        _sp.inputs[0].sign(_priv, _sp)
        check("a signature has been forced onto it", bool(_sp.inputs[0].permit))
        expect_code(lambda: c._check_cco_split(_sp),
                    "SPLIT_SIGNED", "a signed self-split => SPLIT_SIGNED")
        expect_code(lambda: c.validate_tx(_sp, allow_self_split=True),
                    "SELF_DECLARE",
                    "a signed self-split is also rejected at the shape gate (SELF_DECLARE, defense in depth)")

        _sp2 = Transaction.from_json(plan["split"]["tx"])
        try:
            c.validate_tx(_sp2, allow_self_split=True)
            check("the same tx without a signature passes (control)", True)
        except ChainError as e:
            check("the same tx without a signature passes (control)", False, f"{e.code}: {e}")

        print("\n[2] BLOCK_TOO_LARGE: after a closed-loop append the block exceeds the tx-count cap")
        _cap0 = CH.MAX_TXS_PER_BLOCK
        try:
            CH.MAX_TXS_PER_BLOCK = 1
            _u = [u for u in c.utxos.values()
                  if bytes(u.addr) == A and c._is_local(u)][0]
            _txs = []
            for _i in range(2):
                _o = [TxOut(100, B, c.chain_id), TxOut(400, A, c.chain_id)]
                _t = Transaction([TxIn(_u.txid, _u.index, c.chain_id, A)], _o,
                                 f"blkbig:{_i}", None, chain_id=c.chain_id,
                                 ts=int(time.time() * 1000) + _i)
                _t.inputs[0].sign(_priv, _t)
                _txs.append(_t)
            _blk = CH.Block(c.chain_id, len(c.blocks), _txs,
                            c.blocks[-1].hash if c.blocks else "00" * 32,
                            ts=int(time.time()))
            expect_code(lambda: c._assert_block_size(_blk),
                        "BLOCK_TOO_LARGE",
                        f"2 txs > the temporary cap of 1 => BLOCK_TOO_LARGE")
        finally:
            CH.MAX_TXS_PER_BLOCK = _cap0

        print("\n[3] UTXO_SLOT_EXHAUSTED: after a closed-loop append next_idx passes 2^DEPTH")
        _ni0 = c.next_idx
        try:
            _cap = 1 << SXA.DEPTH
            c.next_idx = _cap + 1
            _blk2 = CH.Block(c.chain_id, len(c.blocks), [_txs[0]],
                             c.blocks[-1].hash if c.blocks else "00" * 32,
                             ts=int(time.time()))
            expect_code(lambda: c._assert_block_size(_blk2),
                        "UTXO_SLOT_EXHAUSTED",
                        f"next_idx={_cap + 1} > 2^{SXA.DEPTH} ⇒ UTXO_SLOT_EXHAUSTED")
        finally:
            c.next_idx = _ni0

        print("\n[4] the normal case: neither gate gives a false positive")
        _u2 = [u for u in c.utxos.values()
               if bytes(u.addr) == A and c._is_local(u)][0]
        _t3 = Transaction([TxIn(_u2.txid, _u2.index, c.chain_id, A)],
                          [TxOut(100, B, c.chain_id),
                           TxOut(int(_u2.amount) - 100, A, c.chain_id)],
                          "normal", None, chain_id=c.chain_id,
                          ts=int(time.time() * 1000))
        _t3.inputs[0].sign(_priv, _t3)
        _blk3 = CH.Block(c.chain_id, len(c.blocks), [_t3],
                         c.blocks[-1].hash if c.blocks else "00" * 32,
                         ts=int(time.time()))
        try:
            c._assert_block_size(_blk3)
            check("1 tx with a normal next_idx => allowed", True)
        except ChainError as e:
            check("1 tx with a normal next_idx => allowed", False, f"{e.code}: {e}")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    print(f"\n== result: {_PASS} passed / {_FAIL} failed ==")
    return 1 if _FAIL else 0


if __name__ == "__main__":
    sys.exit(main())
