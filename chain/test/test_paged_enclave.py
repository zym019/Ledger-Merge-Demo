#!/usr/bin/env python3
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

import enclave_core as EC
import smt
import state_commit as SC
from model import block_header_hash_hex
from vstate import PagedLedger

_PASS, _FAIL = 0, 0


def check(name, cond, detail=""):
    global _PASS, _FAIL
    if cond:
        _PASS += 1
        print("  \u2713 " + name)
    else:
        _FAIL += 1
        print("  \u2717 " + name + (("\n      " + str(detail)) if detail else ""))


def rejects(fn, name, exc=EC.TeeStateGap):
    try:
        fn()
    except exc:
        check(name, True)
    except Exception as e:
        check(name, False, f"raised a different exception {type(e).__name__}: {e}")
    else:
        check(name, False, "[*] it passed anyway")


def mk(paged=True):
    return EC.SgxEnclave("t1", "11" * 32, 1, ["t1"],
                         y_pubkey=bytes.fromhex("aa" * 33), paged=paged)


def state(n=3):
    us = {}
    for i in range(n):
        k = ("%064x" % (0x10 + i))
        us[k] = {"chain_id": "x1", "txid": ("%064x" % i), "index": 0,
                 "amount": 10 + i, "addr": "alice", "dst": "x1"}
    return {"utxos": us, "xout_seen": [], "xin_seen": [],
            "balance": sum(10 + i for i in range(n)), "used_auths": []}


def main():
    st = state()
    led = PagedLedger.from_state(st)
    e = mk()
    e._roots["x1"] = led.state_root()
    e._pages["x1"] = led.dirty_nodes()

    print("\nA paged ledger object: read back from root + page images")
    got = e._paged_ledger("x1")
    check("A1 balance read back", got.balance == st["balance"], got.balance)
    check("A2 UTXO count read back", sum(1 for k in st["utxos"] if got.has_utxo(k)) == 3)
    check("A3 the root is unchanged (read-only, no advance)", got.state_root() == led.state_root())

    print("\nB snapshot v3 round-trip + tampering")
    blob = e.export_snapshot("x1")
    e2 = mk()
    e2.import_snapshot(blob, expect_chain="x1")
    check("B1 root restored", e2._roots["x1"] == led.state_root(),
          str(e2._roots.get("x1"))[:16])
    check("B2 page count matches", len(e2._pages["x1"]) == len(led.dirty_nodes()),
          f'{len(e2._pages.get("x1", {}))} vs {len(led.dirty_nodes())}')
    check("B3 the ledger is readable after import", e2._paged_ledger("x1").balance == st["balance"])

    obj = json.loads(EC.unseal_state(blob, e.measurement).decode())
    k0 = sorted(obj["pages"])[0]
    obj["pages"][k0] = {"t": "val", "data": "00"}
    bad = EC.seal_state(json.dumps(obj, sort_keys=True).encode(), e.measurement)
    rejects(lambda: mk().import_snapshot(bad, expect_chain="x1"),
            "B4 altering one page (re-sealable) => rejected")

    print("\nC profile isolation")
    rejects(lambda: mk(paged=False).import_snapshot(blob, expect_chain="x1"),
            "C1 the dict profile rejects a v3 snapshot")
    e_d = mk(paged=False)
    e_d._ledger["x1"] = st
    e_d._cursor["x1"] = "22" * 32
    old_blob = e_d.export_snapshot("x1")
    rejects(lambda: mk(paged=True).import_snapshot(old_blob, expect_chain="x1"),
            "C2 the paged profile rejects a v2 (dict) snapshot")

    print("\nD WAL: paged deltas replay by root")
    e3 = mk()
    e3._roots["x1"] = led.state_root()
    e3._pages["x1"] = led.dirty_nodes()
    delta = {"uadd": {"%064x" % 0x99: {"chain_id": "x1", "txid": "99" * 32,
                                       "index": 0, "amount": 5,
                                       "addr": "bob", "dst": "x1"}},
             "udel": [], "xout_add": [], "xin_add": [], "auth_add": [],
             "balance": st["balance"] + 5}
    led2 = e3._paged_ledger("x1")
    for k, rec in delta["uadd"].items():
        led2.put_utxo(k, rec)
    led2.set_balance(delta["balance"])
    root2 = led2.state_root()
    bh = block_header_hash_hex({"chain_id": "x1", "height": 40,
                                "prev": "00" * 32, "txroot": "00" * 32, "ts": 1})
    scp = SC.genesis_commit("x1")
    sc2 = SC.step(scp, bh, root2)
    rec = {"v": 1, "chain": "x1", "sd_scheme": SC.SD_SCHEME_PAGED,
           "block_hash": bh, "height": 40, "ts": 1, "prev": "00" * 32,
           "delta": delta, "sd": root2, "sc": sc2, "sc_prev": scp,
           "yheads_add": [], "ysegs_add": [], "ycursor": 0, "resp": {}}
    e3.import_delta(EC.seal_state(json.dumps(rec, sort_keys=True).encode(),
                                  e3.measurement))
    check("D1 the root after replay equals the recorded sd", e3._roots["x1"] == root2,
          str(e3._roots.get("x1"))[:16])
    check("D2 balances and UTXOs are applied",
          e3._paged_ledger("x1").balance == st["balance"] + 5
          and e3._paged_ledger("x1").has_utxo("%064x" % 0x99))
    bh2 = block_header_hash_hex({"chain_id": "x1", "height": 41, "prev": bh,
                                 "txroot": "00" * 32, "ts": 2})
    rec_bad = dict(rec, block_hash=bh2, height=41, prev=bh, ts=2,
                   delta={"uadd": {}, "udel": [], "xout_add": [], "xin_add": [],
                          "auth_add": [], "balance": st["balance"] + 5},
                   sd="ff" * 32, sc_prev=sc2,
                   sc=SC.step(sc2, bh2, "ff" * 32))
    rejects(lambda: e3.import_delta(
        EC.seal_state(json.dumps(rec_bad, sort_keys=True).encode(),
                      e3.measurement)),
        "D3 altering sd (root mismatch) => rejected", exc=EC.TeeStateGap)

    print(f"\n== result: {_PASS} passed / {_FAIL} failed ==")
    return 1 if _FAIL else 0


if __name__ == "__main__":
    sys.exit(main())
