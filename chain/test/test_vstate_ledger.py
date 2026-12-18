import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
CHAIN_DIR = os.path.dirname(HERE)
sys.path.insert(0, CHAIN_DIR)

from model import Transaction, TxIn, TxOut, tx_tree_root_sparse
from tee_verify import verify_block, _ukey
from vstate import DictLedger, as_ledger

PASS, FAIL = [], []


def check(name, ok, detail=""):
    (PASS if ok else FAIL).append(name)
    print(("  [ ok ] " if ok else "  [FAIL] ") + name
          + (("  ← " + detail) if detail else ""))
    return ok


BASE = {"bal_salt": 0, "xout_seen": [], "xin_seen": [], "utxos": {},
        "balance_in": 0, "next_idx_in": 0, "y_pubkey": None}


def _hdr(txs, height=0, prev="00" * 32):
    return {"chain_id": "x1", "height": height, "prev": prev,
            "txroot": (tx_tree_root_sparse([t.txid.hex() for t in txs])
                       if txs else "00" * 32), "ts": 0}


def _utxo_txid():
    return bytes.fromhex("33" * 32)


def _vstate(amount=100):
    return {"utxos": {_ukey("x1", _utxo_txid(), 0):
                      {"chain_id": "x1", "txid": _utxo_txid().hex(),
                       "index": 0, "amount": amount,
                       "addr": {"k": "aa" * 33, "h": "bb" * 32}, "dst": "x1"}},
            "xout_seen": [], "xin_seen": [], "balance": 0, "used_auths": []}


def _spend_tx(txid=None, amount=100, idx=0, to=b"bob"):
    return Transaction([TxIn(txid or _utxo_txid(), idx, "x1", b"alice")],
                       [TxOut(amount, to, "x1")], "spend", None,
                       chain_id="x1")


def main():
    print("\nA ledger semantic equivalence (old dict <-> DictLedger)")
    d = _vstate()
    led = DictLedger.from_dict(d)
    check("A1 materialized round-trip equals the original dict", led.to_dict() == d,
          f"{led.to_dict()} vs {d}")

    raw = {"utxos": {_ukey("x1", _utxo_txid(), 0):
                     {"chain_id": "x1", "txid": _utxo_txid().hex(),
                      "index": 0, "amount": 7, "addr": "a", "dst": "x1"}},
           "xout_seen": ["AB" * 32, bytes.fromhex("cd" * 32)],
           "xin_seen": ["EF" * 32, ["11" * 32, "x2"]],
           "balance": 5, "used_auths": [bytes.fromhex("22" * 32)]}
    led2 = DictLedger.from_dict(raw)
    o = led2.to_dict()
    check("A2 bytes/uppercase keys normalized",
          o["xout_seen"] == sorted(["ab" * 32, "cd" * 32])
          and ("ef" * 32) in [h for h, _ in o["xin_seen"]]
          and ("22" * 32) in o["used_auths"], str(o["xout_seen"])[:60])
    check("A3 legacy xin (bare key string) records an empty source chain",
          dict((h, s) for h, s in o["xin_seen"])["ef" * 32] == "")

    check("A4 has/get/pop/put match dict",
          led.has_utxo(_ukey("x1", _utxo_txid(), 0))
          and led.get_utxo(_ukey("x1", _utxo_txid(), 0))["amount"] == 100
          and led.pop_utxo(_ukey("x1", _utxo_txid(), 0))["amount"] == 100
          and not led.has_utxo(_ukey("x1", _utxo_txid(), 0))
          and led.pop_utxo("nonexistent") is None)
    led.put_utxo("k", {"amount": 1})
    led.add_xout("o")
    led.add_xin("i", "x2")
    led.add_auth("a")
    led.set_balance(9)
    check("A5 writes visible after materialization",
          led.to_dict()["utxos"]["k"]["amount"] == 1
          and led.to_dict()["xout_seen"] == ["o"]
          and led.to_dict()["xin_seen"] == [["i", "x2"]]
          and led.to_dict()["used_auths"] == ["a"]
          and led.balance == 9)

    print("\nB verify_block: dict input vs Ledger input => derived identical field by field")
    tx = _spend_tx()
    ok1, why1, d1 = verify_block("x1", _hdr([tx]), [tx], BASE,
                                 vstate=_vstate())
    ok2, why2, d2 = verify_block("x1", _hdr([tx]), [tx], BASE,
                                 vstate=DictLedger.from_dict(_vstate()))
    check("B1 both ledger forms can be signed", ok1 and ok2, f"{why1} / {why2}")
    _skip = {"vstate_out"}
    _same = all(d1[k] == d2[k] for k in d1 if k not in _skip)
    check("B2 derived identical field by field (except the materialized view)", _same,
          "; ".join(k for k in d1 if k not in _skip and d1[k] != d2[k])[:120])
    check("B3 final ledger is identical", d1["vstate_out"] == d2["vstate_out"])
    check("B4 deltas are identical (uadd/udel/balance...)",
          d1["vstate_delta"] == d2["vstate_delta"],
          f"{d1['vstate_delta']} vs {d2['vstate_delta']}")
    check("B5 balance goes to zero (100 - 100)",
          d1["balance_plain"] == 0 and d2["balance_plain"] == 0,
          f"{d1.get('balance_plain')} / {d2.get('balance_plain')}")

    print("\nC a rejected sign leaves no partial changes (in-block atomicity)")
    tx2 = _spend_tx(to=b"carol")
    okc, whyc, _ = verify_block("x1", _hdr([tx, tx2]), [tx, tx2], BASE,
                                vstate=_vstate())
    check("C1 in-block double spend => rejected (point 4, not a duplicate txid)",
          not okc and "point 4:" in whyc, whyc)
    vs = _vstate()
    verify_block("x1", _hdr([tx, tx2]), [tx, tx2], BASE, vstate=vs)
    check("C2 the dict input is unchanged (still holds that UTXO)",
          _ukey("x1", _utxo_txid(), 0) in vs["utxos"] and vs["balance"] == 0)
    ledc = DictLedger.from_dict(_vstate())
    verify_block("x1", _hdr([tx, tx2]), [tx, tx2], BASE, vstate=ledc)
    check("C3 the Ledger input is unchanged",
          ledc.has_utxo(_ukey("x1", _utxo_txid(), 0)) and ledc.balance == 0)

    print("\nD as_ledger copy semantics")
    src = _vstate()
    got = as_ledger(src)
    got.pop_utxo(_ukey("x1", _utxo_txid(), 0))
    got.set_balance(12345)
    check("D1 mutating the ledger object does not touch the input dict",
          src["utxos"] and src["balance"] == 0)
    led0 = DictLedger.from_dict(_vstate())
    got2 = as_ledger(led0)
    got2.pop_utxo(_ukey("x1", _utxo_txid(), 0))
    check("D2 passing a DictLedger also copies (dup)",
          led0.has_utxo(_ukey("x1", _utxo_txid(), 0)))
    check("D3 None => an empty ledger", as_ledger(None).to_dict() ==
          {"utxos": {}, "xout_seen": [], "xin_seen": [], "balance": 0,
           "used_auths": []})

    print(f"\npassed {len(PASS)} / failed {len(FAIL)}")
    if FAIL:
        print("failures: " + "; ".join(FAIL))
    return 0 if not FAIL else 1


if __name__ == "__main__":
    raise SystemExit(main())
