import json
import os
import sys

_HERE = os.path.dirname(os.path.abspath(__file__))
CHAIN_DIR = os.path.dirname(_HERE)
sys.path.insert(0, CHAIN_DIR)

import state_commit as SC
from model import block_header_hash_hex
from enclave_core import (SgxEnclave, seal_state, unseal_state,
                          TeeStateGap, TeeError)

PASS, FAIL = [], []


def check(name, ok, detail=""):
    (PASS if ok else FAIL).append(name)
    print(("  [ ok ] " if ok else "  [FAIL] ") + name
          + (("  ← " + detail) if detail else ""))
    return ok


def _ledger(amount=100, addr="alice", extra_auth=None, extra_xin=None):
    u = {"x1|" + "aa" * 32 + "|0": {"chain_id": "x1", "txid": "aa" * 32,
                                    "index": 0, "amount": amount,
                                    "addr": addr, "dst": "x1", "slot": 0}}
    L = {"utxos": u, "xout_seen": [], "xin_seen": [], "balance": amount,
         "used_auths": []}
    if extra_auth:
        L["used_auths"] = [extra_auth]
    if extra_xin:
        L["xin_seen"] = [[extra_xin, "x2"]]
    return L


print("== A. ledger digest: determinism + sensitivity ==")
L = _ledger()
d0 = SC.ledger_digest("x1", L)
check("A0 the same content digests identically", SC.ledger_digest("x1", _ledger()) == d0)

_u2 = dict(L["utxos"])
_u2["x1|" + "bb" * 32 + "|1"] = {"chain_id": "x1", "txid": "bb" * 32,
                                 "index": 1, "amount": 7, "addr": "bob",
                                 "dst": "x1", "slot": 1}
_la = dict(L, utxos=_u2)
_lb = dict(L, utxos={k: _u2[k] for k in reversed(list(_u2))})
check("A1 utxo insertion order does not change the digest", SC.ledger_digest("x1", _la)
      == SC.ledger_digest("x1", _lb))

check("A2 changing an amount => the digest changes", SC.ledger_digest("x1", _ledger(amount=101)) != d0)
check("A3 changing the payee => the digest changes", SC.ledger_digest("x1", _ledger(addr="mallory")) != d0)
check("A4 adding a used nonce => the digest changes",
      SC.ledger_digest("x1", _ledger(extra_auth="cd" * 32)) != d0)
check("A5 adding an xin dedup record => the digest changes",
      SC.ledger_digest("x1", _ledger(extra_xin="ee" * 32)) != d0)
check("A6 changing the chain id => the digest changes",
      SC.ledger_digest("x2", _ledger()) != d0)

print("\n== B. the commitment chain binds the block header ==")


def _bh(height, prev, txroot, ts):
    return block_header_hash_hex({"chain_id": "x1", "height": int(height),
                                  "prev": prev, "txroot": txroot,
                                  "ts": int(ts)})


BH0 = _bh(0, "00" * 32, "aa" * 32, 1)
BH1 = _bh(1, BH0, "bb" * 32, 2)
g = SC.genesis_commit("x1")
sc0 = SC.step(g, BH0, d0)
sc1 = SC.step(sc0, BH1, d0)
check("B1 same ledger, different header => different commitment", SC.step(g, BH1, d0) != sc0)
check("B2 same header, different ledger => different commitment", SC.step(g, BH0, SC.ledger_digest("x1", _ledger(amount=99))) != sc0)
check("B3 the chain advances to the next block commitment", sc1 == SC.step(sc0, BH1, d0) and sc1 != sc0)
check("B4 the genesis sentinel differs from every block commitment", g not in (sc0, sc1))

print("\n== C. host tampering with the WAL / snapshot must be rejected ==")
KEY = "11" * 32
enc = SgxEnclave("t1", KEY, 3, ["t1", "t2", "t3", "t4"], y_pubkey=None)


def _delta_blob(prev_bh, height, delta, sd, sc, sc_prev, bh, extra=None):
    obj = {"v": 1, "chain": "x1", "block_hash": bh, "height": height,
           "prev": prev_bh, "delta": delta, "sd": sd, "sc": sc,
           "sc_prev": sc_prev, "yheads_add": [], "ycursor": -1}
    if extra:
        obj.update(extra)
    return seal_state(json.dumps(obj, sort_keys=True).encode(), enc.measurement)


L0 = _ledger()
sd0 = SC.ledger_digest("x1", L0)
sc0 = SC.step(g, BH0, sd0)
delta0 = {"uadd": dict(L0["utxos"]), "udel": [], "xout_add": [], "xin_add": [],
          "auth_add": [], "balance": 100}
enc.import_delta(_delta_blob("00" * 32, 0, delta0, sd0, sc0, g, BH0))
check("C1 a normal delta replays (genesis block)",
      enc.state_commit("x1") == sc0 and len(enc._ledger["x1"]["utxos"]) == 1,
      f"sc={str(enc.state_commit('x1'))[:12]}…")

_bad_delta = dict(delta0)
_bad_delta["uadd"] = {k: dict(v, amount=999) for k, v in delta0["uadd"].items()}
enc2 = SgxEnclave("t1", KEY, 3, ["t1", "t2", "t3", "t4"], y_pubkey=None)
try:
    enc2.import_delta(_delta_blob("00" * 32, 0, _bad_delta, sd0, sc0, g, BH0))
    check("C2 changing the delta amount (keeping the old sd/sc) => must be rejected", False, "it passed anyway")
except TeeStateGap as e:
    check("C2 changing the delta amount (keeping the old sd/sc) => must be rejected", True, str(e)[:60])
except TeeError as e:
    check("C2 changing the delta amount (keeping the old sd/sc) => must be rejected", True, f"{type(e).__name__}: {e}"[:60])

_f = _ledger(amount=1000)
_sdf = SC.ledger_digest("x1", _f)
_scf = SC.step(g, BH0, _sdf)
enc3 = SgxEnclave("t1", KEY, 3, ["t1", "t2", "t3", "t4"], y_pubkey=None)
enc3.import_delta(_delta_blob("00" * 32, 0, {**delta0,
                                             "uadd": dict(_f["utxos"]),
                                             "balance": 1000},
                              _sdf, _scf, g, BH0))
check("C3 a consistent forgery (sd/sc recomputed) loads, but its sc differs from the honest chain => y can detect it",
      enc3.state_commit("x1") == _scf and _scf != sc0,
      f"{str(_scf)[:12]}… ≠ {str(sc0)[:12]}…")

enc4 = SgxEnclave("t1", KEY, 3, ["t1", "t2", "t3", "t4"], y_pubkey=None)
try:
    enc4.import_delta(_delta_blob("00" * 32, 0, delta0, sd0, sc0, "99" * 32, BH0))
    check("C4 changing sc_prev => must be rejected", False, "it passed anyway")
except TeeStateGap as e:
    check("C4 changing sc_prev => must be rejected", True, str(e)[:60])

enc.import_delta(_delta_blob("00" * 32, 0, delta0, sd0, sc0, g, BH0))
_snap = enc.export_snapshot("x1")
_obj = json.loads(unseal_state(_snap, enc.measurement).decode())
_obj["ledger"]["utxos"] = {k: dict(v, amount=5000)
                           for k, v in _obj["ledger"]["utxos"].items()}
_tampered = seal_state(json.dumps(_obj, sort_keys=True).encode(),
                       enc.measurement)
enc5 = SgxEnclave("t1", KEY, 3, ["t1", "t2", "t3", "t4"], y_pubkey=None)
try:
    enc5.import_snapshot(_tampered, expect_chain="x1")
    check("C5 changing the snapshot ledger (resealed, old sd kept) => must be rejected", False, "it passed anyway")
except TeeError as e:
    check("C5 changing the snapshot ledger (resealed, old sd kept) => must be rejected", True, str(e)[:60])

enc6 = SgxEnclave("t1", KEY, 3, ["t1", "t2", "t3", "t4"], y_pubkey=None)
enc6.import_snapshot(_snap, expect_chain="x1")
check("C6 the original snapshot still loads and keeps its commitment", enc6.state_commit("x1") == sc0,
      f"sc={str(enc6.state_commit('x1'))[:12]}…")

print("\n== D. y-side commitment chain checks (check_chain) ==")


def _tee(sc, scp, sd):
    return {"state_commit": sc, "state_commit_prev": scp, "state_digest": sd}


ok, why = SC.check_chain(None, "x1", 0, "00" * 32, "aa" * 32, 1, _tee(sc0, g, sd0))
check("D1 h0 links to the genesis sentinel => passes", ok, why)
ok, why = SC.check_chain(None, "x1", 1, "00" * 32, "aa" * 32, 1, _tee(sc0, g, sd0))
check("D2 receiving h1 with no anchor => rejected", not ok, why)
ok, why = SC.check_chain((0, sc0), "x1", 1, BH0, "bb" * 32, 2, _tee(sc1, sc0, d0))
check("D3 h1 chaining to the h0 sc => passes", ok, why)
ok2, why2 = SC.check_chain((0, _scf), "x1", 1, BH0, "bb" * 32, 2, _tee(sc1, sc0, d0))
check("D4 the previous sc was swapped (consistent forgery) => rejected", (not ok2), why2)
ok, why = SC.check_chain((0, sc0), "x1", 2, BH0, "bb" * 32, 3, _tee(sc1, sc0, d0))
check("D5 skipping a height (h0 -> h2) => rejected", not ok, why)
ok, why = SC.check_chain((0, sc0), "x1", 1, BH0, "bb" * 32, 2,
                         _tee(sc1, sc0, SC.ledger_digest("x1", _ledger(amount=7))))
check("D6 sc is inconsistent with (sc_prev, header, sd) => rejected", not ok, why)
ok, why = SC.check_chain((0, sc0), "x1", 1, BH0, "bb" * 32, 2,
                         {"state_commit": sc1, "multisig": "00"})
check("D7 a missing commitment field => rejected", not ok, why)

print("\nresult: %d passed / %d failed" % (len(PASS), len(FAIL)))
sys.exit(1 if FAIL else 0)
