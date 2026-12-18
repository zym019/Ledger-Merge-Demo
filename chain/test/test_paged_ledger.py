#!/usr/bin/env python3
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
CHAIN_DIR = os.path.dirname(HERE)
sys.path.insert(0, CHAIN_DIR)

from model import Transaction, TxIn, TxOut, tx_tree_root_sparse
from tee_verify import verify_block, _ukey
from vstate import PagedLedger, LedgerUnavailable, DictLedger

PASS, FAIL = [], []


def check(name, ok, detail=""):
    (PASS if ok else FAIL).append(name)
    print(("  [ ok ] " if ok else "  [FAIL] ") + name
          + (("  ← " + detail) if detail else ""))
    return ok


BASE = {"bal_salt": 0, "xout_seen": [], "xin_seen": [], "utxos": {},
        "balance_in": 0, "next_idx_in": 0, "y_pubkey": None}
TXID0 = bytes.fromhex("33" * 32)


def _hdr(txs, height=0, prev="00" * 32):
    return {"chain_id": "x1", "height": height, "prev": prev,
            "txroot": (tx_tree_root_sparse([t.txid.hex() for t in txs])
                       if txs else "00" * 32), "ts": 0}


def _state():
    return {"utxos": {_ukey("x1", TXID0, 0):
                      {"chain_id": "x1", "txid": TXID0.hex(), "index": 0,
                       "amount": 100,
                       "addr": {"k": "aa" * 33, "h": "bb" * 32}, "dst": "x1"}},
            "xout_seen": [("cc" * 32)], "xin_seen": [("dd" * 32, "x2")],
            "balance": 7, "used_auths": ["ee" * 32]}


def _spend(txid=None, amount=100, idx=0, to=b"bob"):
    return Transaction([TxIn(txid or TXID0, idx, "x1", b"alice")],
                       [TxOut(amount, to, "x1")], "spend", None, chain_id="x1")


def _provider(*ledgers):
    store = {}
    for led in ledgers:
        store.update(led.dirty_nodes())
    return store


def main():
    st = _state()
    tx1 = _spend()

    print("\nA the same block: dict and PagedLedger derived fields agree field by field")
    ok_d, why_d, der_d = verify_block("x1", _hdr([tx1]), [tx1], BASE, vstate=st)
    boot = PagedLedger.from_state(st)
    store = _provider(boot)
    led = PagedLedger(boot.state_root(), store.get)
    ok_p, why_p, der_p = verify_block("x1", _hdr([tx1]), [tx1], BASE, vstate=led)
    check("A1 both sides pass", ok_d and ok_p, f"{why_d} / {why_p}")
    diff = []
    for k in sorted(set(der_d) | set(der_p)):
        if k in ("vstate_out", "state_root"):
            continue
        if der_d.get(k) != der_p.get(k):
            diff.append(k)
    check("A2 identical field by field apart from the shape fields", not diff, f"differing fields: {diff}")
    check("A3 paged mode materializes nothing (vstate_out=None)", der_p.get("vstate_out") is None,
          repr(der_p.get("vstate_out"))[:40])
    check("A4 paged mode yields a 32B state root", len(der_p.get("state_root") or "") == 64,
          str(der_p.get("state_root"))[:16])
    check("A5 dict mode yields no state_root", der_d.get("state_root") == "")

    print("\nB the root agrees with the final state")
    want = PagedLedger.from_state(der_d["vstate_out"]).state_root()
    check("B1 state_root == the tree root rebuilt from the final dict", der_p["state_root"] == want,
          f"{str(der_p['state_root'])[:16]} vs {want[:16]}")
    check("B2 the closing balance agrees too (derived.balance is the commitment hash, compared against the ledger balance)",
          der_d["vstate_out"]["balance"] == led.balance,
          f'{der_d["vstate_out"]["balance"]} vs {led.balance}')

    print("\nC two blocks in a row: after block 1 dirty nodes enter the page store, block 2 continues")
    store.update(led.dirty_nodes())
    tx2 = _spend(txid=tx1.txid, idx=0, amount=100, to=b"carol")
    prev1 = "11" * 32
    ok_d2, why_d2, der_d2 = verify_block("x1", _hdr([tx2], height=1, prev=prev1),
                                         [tx2], BASE, vstate=der_d["vstate_out"],
                                         last_verified=prev1,
                                         last_verified_height=0)
    led2 = PagedLedger(led.state_root(), store.get)
    ok_p2, why_p2, der_p2 = verify_block("x1", _hdr([tx2], height=1, prev=prev1),
                                         [tx2], BASE, vstate=led2,
                                         last_verified=prev1,
                                         last_verified_height=0)
    check("C1 both sides pass on the second block", ok_d2 and ok_p2, f"{why_d2} / {why_p2}")
    want2 = PagedLedger.from_state(der_d2["vstate_out"]).state_root()
    check("C2 the second block root agrees", der_p2.get("state_root") == want2,
          f"{str(der_p2.get('state_root'))[:16]} vs {want2[:16]}")

    print("\nD fail-closed")
    pf = led2._proof("u:" + _ukey("x1", tx1.txid, 0))
    victim = None
    for lv in pf["levels"]:
        for k in lv["kids"]:
            if k and k in store:
                victim = k
                break
        if victim:
            break
    del store[victim]
    led3 = PagedLedger(led2.state_root(), store.get)
    try:
        led3.has_utxo(_ukey("x1", tx1.txid, 0))
        check("D1 a missing page => LedgerUnavailable", False, "it returned a result anyway")
    except LedgerUnavailable:
        check("D1 a missing page => LedgerUnavailable", True)
    except Exception as e:
        check("D1 a missing page => LedgerUnavailable", False, f"{type(e).__name__}: {e}")
    try:
        led3.to_dict()
        check("D2 paged to_dict raises straight away", False, "it materialized anyway")
    except RuntimeError as e:
        check("D2 paged to_dict raises straight away", "cannot materialize" in str(e), str(e)[:60])

    print("\nE empty state / single-key boundaries")
    e0 = PagedLedger.empty()
    check("E1 an empty ledger has balance 0", e0.balance == 0)
    check("E2 the empty root = 32 zero bytes", e0.state_root() == "00" * 32)
    e0.set_balance(9)
    check("E3 after writing a balance the root changes and reads back", e0.balance == 9 and e0.state_root() != "00" * 32)

    print(f"\npassed {len(PASS)} / failed {len(FAIL)}")
    if FAIL:
        print("failures: ", FAIL)
    return 1 if FAIL else 0


if __name__ == "__main__":
    raise SystemExit(main())
