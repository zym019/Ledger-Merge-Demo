import sys
import os

HERE = os.path.dirname(os.path.abspath(__file__))
CHAIN_DIR = os.path.dirname(HERE)
sys.path.insert(0, CHAIN_DIR)

from model import (Transaction, TxIn, TxOut, tx_tree_root_sparse,
                   mark_digest)
import bls_multisig as MS
from tee_verify import verify_block
from zkcore.step_xaddr import TXDEPTH

PASS, FAIL = [], []


def check(name, ok, detail=""):
    (PASS if ok else FAIL).append(name)
    print(("  [ ok ] " if ok else "  [FAIL] ") + name
          + (("  ← " + detail) if detail else ""))
    return ok


def _hdr(txs, height=0):
    return {"chain_id": "x1", "height": height, "prev": "00" * 32,
            "txroot": (tx_tree_root_sparse([t.txid.hex() for t in txs])
                       if txs else "00" * 32), "ts": 0}


BASE = {"bal_salt": 0, "xout_seen": [], "xin_seen": [], "utxos": {},
        "balance_in": 0, "next_idx_in": 0, "y_pubkey": None}


def _auth(op="mint", amount=100, nonce="ab" * 8):
    return {"payload": {"op": op, "chain_id": "x1", "amount": amount,
                        "expiry_height": 1000, "nonce": nonce}}


def main():
    print("\nA cross-chain shapes (must be judged even when one side is empty)")
    tx = Transaction([], [TxOut(100, b"bob", "x2")], "mint-to-remote",
                     _auth("mint", 100), chain_id="x1")
    ok, why, _ = verify_block("x1", _hdr([tx]), [tx], BASE, vstate=BASE)
    check("A1 0_in + CCO => rejected (point 4b, not caught by point 9)", not ok and "4b" in why, why)

    src = bytes.fromhex("22" * 32)
    tx2 = Transaction([TxIn(src, 0, "x2", b"alice")], [], "cci-burn",
                      _auth("burn", 100), chain_id="x1")
    ok2, why2, _ = verify_block("x1", _hdr([tx2]), [tx2], BASE, vstate=BASE)
    check("A2 CCI + 0_out => rejected (point 4b / point 7 hits first)", not ok2, why2)

    u = bytes.fromhex("33" * 32)
    tx3 = Transaction([TxIn(u, 0, "x1", b"alice")],
                      [TxOut(100, b"bob", "x2")], "cco", None, chain_id="x1")
    ok3, why3, _ = verify_block("x1", _hdr([tx3]), [tx3], BASE, vstate=BASE)
    check("A3 a 1_in/1_out CCO is not wrongly killed by 4b", not ok3 and "4b" not in why3, why3)

    tx4 = Transaction([TxIn(u, 0, "x1", b"alice")],
                      [TxOut(0, b"bob", "x2")], "cco-zero", None, chain_id="x1")
    ok4, why4, _ = verify_block("x1", _hdr([tx4]), [tx4], BASE, vstate=BASE)
    check("A4 a cross-chain output amount of 0 => rejected", not ok4, why4)

    print("\nB the tx-count cap (txroot covers only the first 2^TXDEPTH txs)")
    cap = 1 << TXDEPTH
    txs = [Transaction([], [TxOut(1, b"a", "x1")], f"r{i}", None, chain_id="x1")
           for i in range(cap)]
    tail = Transaction([], [TxOut(1, b"z", "x1")], "tail", None, chain_id="x1")
    okc, whyc, _ = verify_block("x1", _hdr(txs), txs, BASE, vstate=BASE)
    check(f"B1 {cap} txs (exactly at the cap) are not blocked by the tx-count cap",
          "exceeds the cap" not in whyc, whyc)
    okb, whyb, _ = verify_block("x1", _hdr(txs + [tail]), txs + [tail],
                                BASE, vstate=BASE)
    check(f"B2 {cap + 1} txs => rejected (the root does not cover tx {cap + 1})",
          not okb and "exceeds the cap" in whyb, whyb)

    print("\nC the signing surface = the x header + mark (no state quantities)")
    sk, pk = MS.keygen()
    base = dict(chain_id="x1", height=1, prev="00" * 32, txroot="11" * 32,
                ts=1700000000, mark=3)
    msg = mark_digest(**base)
    sig = MS.sign(sk, msg)
    check("C1 a normal signature verifies", MS.verify([pk], msg, sig, 1))
    for name, kw in (("height", {"height": 2}), ("prev", {"prev": "22" * 32}),
                     ("txroot", {"txroot": "33" * 32}), ("mark", {"mark": 2}),
                     ("ts", {"ts": 1700000001})):
        m2 = mark_digest(**{**base, **kw})
        check(f"C altered {name} => verification fails", not MS.verify([pk], m2, sig, 1))
    try:
        mark_digest("x1", 1, "00" * 32, "11" * 32, 1700000000, 3, 1000)
        check("C the signing surface rejects extra parameters such as balances (no amount leaked to y)", False)
    except TypeError:
        check("C the signing surface rejects extra parameters such as balances (no amount leaked to y)", True)

    print(f"\npassed {len(PASS)} / failed {len(FAIL)}")
    if FAIL:
        print("failures: " + "; ".join(FAIL))
    return 0 if not FAIL else 1


if __name__ == "__main__":
    raise SystemExit(main())
