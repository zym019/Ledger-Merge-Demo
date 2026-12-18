import hashlib
import json
import os
import shutil
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
CHAIN_DIR = os.path.dirname(HERE)
ROOT = os.path.dirname(CHAIN_DIR)
sys.path.insert(0, CHAIN_DIR)

import config as C
from chain import ChainError, XChain, derive_user_priv
from model import (Transaction, TxIn, TxOut, declaration_payload_v2,
                   quote_payload, recipient_to_json)
import identity_bls as IB

A, B = b"alice", b"bob"
P1, P2 = b"alice~20270501~90", b"alice~20271001~90"
KID1 = "alice~20270501~90"
KID1_DATED = f"alice~20270501~90-{IB.default_key_expiry(3650)}"
KID2 = "alice~20271001~90"
KEY_EXPIRY = IB.default_key_expiry(3650)
PASS, FAIL = [], []


def check(name, cond, extra=""):
    (PASS if cond else FAIL).append(name)
    print(("  [OK] " if cond else "  [XX] ") + name + (("   " + extra) if extra else ""))


def build_config(tmp, accounts=None, **params):
    os.makedirs(tmp, exist_ok=True)
    with open(os.path.join(ROOT, "config.x1.json"), encoding="utf-8") as f:
        cfg = json.load(f)
    cfg["node"].update({"id": "x1", "port": 0, "host": "127.0.0.1",
                        "bind_host": "127.0.0.1",
                        "data_root": os.path.join(tmp, "data", "x1")})
    cfg["storage"]["root"] = os.path.join(tmp, "data")
    cfg["params"]["proof_mode"] = "zk"
    cfg["params"].update({"offline_max_amount": 0, "offline_min_balance": 0,
                          "offline_daily_limit": 0})
    if accounts:
        cfg["params"]["offline_accounts"] = accounts
    cfg["params"].update(params)
    cfg.pop("genesis_bal_commit", None)
    path = os.path.join(tmp, "config.test.json")
    with open(path, "w", encoding="utf-8") as f:
        json.dump(cfg, f, ensure_ascii=False, indent=2)
    return C.load(path)


def make_chain(tmp, accounts=None, **params):
    cfg = build_config(tmp, accounts=accounts, **params)
    c = XChain(cfg, cfg["chain_cfg"], log=lambda *_a: None)
    c._t0_ms = c.now_ms()
    return c


def seed(chain, pubs_amounts):
    txs = []
    for pub, amount in pubs_amounts:
        auth = {"payload": {"op": "mint", "chain_id": chain.chain_id,
                            "amount": int(amount), "expiry_height": 80_000,
                            "nonce": os.urandom(8).hex()}}
        tx = Transaction([], [TxOut(int(amount), bytes(pub), chain.chain_id)],
                         "seed", auth, chain_id=chain.chain_id,
                         ts=int(time.time() * 1000))
        tx.is_mint = True
        txs.append(tx)
    with chain._lock:
        return chain._pack_block(txs, None)


def advance_days(chain, days):
    chain._fake_now_ms = int(chain.now_ms() + int(days) * 86400 * 1000)
    seed(chain, [(b"clock-%d" % len(chain.blocks), 1)])


def advance(chain, n=1):
    for _ in range(n):
        _clock = ("clock-%d" % len(chain.blocks)).encode()
        seed(chain, [(_clock, 1)])
    chain._fake_now_ms = int(chain._t0_ms + len(chain.blocks)
                             * chain.block_time_sec * 1000)


def utxos_of(chain, pub):
    return sorted((u for u in chain.utxos.values() if bytes(u.addr) == bytes(pub)),
                  key=lambda u: (int(u.amount), u.txid.hex()))


def expect(fn, code, name):
    try:
        fn()
        check(name, False, "* it was accepted anyway")
    except ChainError as e:
        _want = code if isinstance(code, (tuple, list, set)) else (code,)
        check(name, e.code in _want, f"{e.code}: {str(e)[:64]}")


def rekey(chain, item, new_from_id):
    q = quote_payload(chain.chain_id, item["addr"], item["amount"],
                      bytes.fromhex(item["nonce"]),
                      item["b_ts"], item.get("remark") or "")
    pl = declaration_payload_v2(chain.chain_id, hashlib.sha256(q).digest())
    item = dict(item)
    item["from_id"] = new_from_id
    item["signature"] = bytes(IB.sign(int(chain.bls_master), new_from_id, pl))
    return item


def main():
    if not hasattr(IB, "sign"):
        print("blspy is missing, skipping"); return 0
    root = tempfile.mkdtemp(prefix="offline_only_")
    try:
        _run(root)
    finally:
        shutil.rmtree(root, ignore_errors=True)
    print(f"\npassed {len(PASS)} / failed {len(FAIL)}")
    if FAIL:
        print("failures: ", FAIL)
    return 1 if FAIL else 0


def _run(root):
    print("\nA registry validation (managed by X; a bad entry makes the node refuse to start)")
    c = make_chain(os.path.join(root, "c0"), accounts={
        "alice~20270501~90": {"main": "alice", "expiry_height": 100,
                      "key_id": KID1}})
    st = c.offline_acct_status("alice~20270501~90")
    check("A1 a legal entry: offline_only / current key_id / remaining height",
          st and st["offline_only"] and st["key_id"] == KID1
          and st["expiry_ms"] > c.now_ms())
    for _bad, _tag in (
            ({"alice~20270501~90": {"main": "alice~20270501~90", "expiry_height": 9,
                            "key_id": KID1}}, "main is itself"),
            ({"bob": {"main": "alice", "expiry_height": 9,
                      "key_id": "bob-20270501"}}, "the handle is not prefixed by main"),
            ({"alice~20270501~90": {"main": "alice", "expiry_height": 9,
                            "key_id": "bob-20270501"}}, "the key_id subject does not match"),
            ({"alice~20271001~90": {"main": "alice", "expiry_height": 9,
                             "key_id": KID2, "prev": "nope"}}, "prev does not exist")):
        try:
            make_chain(os.path.join(root, "bad_" + _tag.replace(" ", "_")),
                       accounts=_bad)
            check(f"A2 an illegal registry entry ({_tag}) => refuses to start", False)
        except ChainError as e:
            check(f"A2 an illegal registry entry ({_tag}) => refuses to start",
                  e.code == "OFFLINE_ACCT_CFG", str(e)[:50])

    print("\nB one-way valve: funds can only leave as offline tickets")
    acc = {"alice~20270501~90": {"main": "alice", "expiry_height": 10 ** 6,
                         "key_id": KID1}}
    c = make_chain(os.path.join(root, "c1"), accounts=acc)
    seed(c, [(A, 1000), (P1, 300), (B, 500)])
    u_off = utxos_of(c, P1)[0]
    _p_priv = derive_user_priv(c.user_master, "alice~20270501~90")

    _it = c._decl_item(u_off, B, 100, _p_priv, offline=False)
    expect(lambda: c.submit(c._decl_tx([_it], "t")), "OFFLINE_ONLY",
           "B1 an online transfer out of an offline pool => OFFLINE_ONLY (one-way valve)")
    _it = c._decl_item(u_off, A, 100, _p_priv, offline=False)
    expect(lambda: c.submit(c._decl_tx([_it], "t")), "OFFLINE_ONLY",
           "B2 even a transfer to its own main is rejected (before expiry only tickets may leave)")
    _it = c._decl_item(u_off, B, 100, 0, offline=True)
    try:
        c.submit(c._decl_tx([_it], "t"))
        check("B3 an offline ticket redeems normally (the only exit)", True)
    except ChainError as e:
        check("B3 an offline ticket redeems normally (the only exit)", False, f"{e.code}: {e}")
    try:
        c.transfer(derive_user_priv(c.user_master, "alice"), A, B, 50,
                   remark="t")
        check("B4 an unregistered ordinary account is unaffected (online transfers still work)", True)
    except ChainError as e:
        check("B4 an unregistered ordinary account is unaffected (online transfers still work)", False,
              f"{e.code}: {e}")

    print("\nC expiry: **date-driven** (time + N inside the address), not block height")
    _ymd = time.strftime("%Y%m%d", time.gmtime())
    _pool = "alice~%s~90" % _ymd
    c2 = make_chain(os.path.join(root, "c2"), accounts={
        _pool: {"main": "alice", "expiry_height": 10 ** 9, "key_id": _pool}})
    _P1 = _pool.encode()
    seed(c2, [(A, 1000), (_P1, 300), (_P1, 200)])
    check("C1 before expiry: the valve holds and nothing is frozen",
          c2.offline_acct_status(_pool)["frozen"] is False)
    _st = c2.offline_acct_status(_pool)
    check("C2 the view exposes both the stop-signing and the sweep-back time (both from the address date)",
          _st["expiry_ms"] > 0 and _st["sweep_ms"] > _st["expiry_ms"],
          f"exp_ms={_st['expiry_ms']} sweep_ms={_st['sweep_ms']}")
    _us = utxos_of(c2, _P1)
    check("C0 the offline pool is consolidated into 1 coin of 500 by the end of the block (closed loop inside the block)",
          len(_us) == 1 and int(_us[0].amount) == 500,
          str([int(u.amount) for u in _us]))
    _up = _us[0]
    _t1 = c2._decl_item(_up, B, 300, 0, offline=True)
    _t2 = c2._decl_item(_up, B, 200, 0, offline=True)
    advance_days(c2, 1)
    _st = c2.offline_acct_status(_pool)
    check("C3 after expiry: signing stops (frozen) but tickets are still alive (tickets_alive)",
          _st["frozen"] is True and _st["tickets_alive"] is True
          and _st["sweepable"] is False,
          f"frozen={_st['frozen']} alive={_st['tickets_alive']}")
    try:
        c2.submit(c2._decl_tx([_t1], "t"))
        c2.pack_block()
        check("C4 * tickets already signed still redeem after expiry (grace period)", True)
    except ChainError as e:
        check("C4 * tickets already signed still redeem after expiry (grace period)", False, f"{e.code}: {e}")
    expect(lambda: c2._decl_item(_up, B, 200, 0, offline=True),
           "OFFLINE_ACCT_EXPIRED", "C5 no **new** tickets are signed after expiry")
    _p2_priv = derive_user_priv(c2.user_master, _pool)
    _u_rest = utxos_of(c2, _P1)[0]
    check("C4' after redeeming, only 200 of change is left in the pool", int(_u_rest.amount) == 200,
          str(int(_u_rest.amount)))
    expect(lambda: c2.transfer(_p2_priv, _P1, A, 200,
                                remark="early-reclaim",
                                ref=_u_rest.txid.hex()),
           "OFFLINE_ONLY", "C6 no early sweep during the grace period (keeps A from draining the pool)")
    advance_days(c2, 91)
    _st = c2.offline_acct_status(_pool)
    check("C7 past sweep: tickets are void and the pool can be swept back",
          _st["tickets_alive"] is False and _st["sweepable"] is True)
    expect(lambda: c2.submit(c2._decl_tx([_t2], "late")),
           ("OFFLINE_ACCT_EXPIRED", "DECL_EXPIRED"),
           "C8 tickets are void once the grace period ends (OFFLINE_ACCT_EXPIRED / DECL_EXPIRED)")
    _a_before = sum(int(u.amount) for u in utxos_of(c2, A))
    try:
        c2.transfer(_p2_priv, _P1, A, 200, remark="reclaim",
                    ref=_u_rest.txid.hex())
        c2.pack_block()
        check("C9 after the grace period a transfer back to main is allowed (sweep)", True)
    except ChainError as e:
        check("C9 after the grace period a transfer back to main is allowed (sweep)", False, f"{e.code}: {e}")
    check("C10 main gains 200 and the pool is empty",
          sum(int(u.amount) for u in utxos_of(c2, A)) == _a_before + 200
          and not utxos_of(c2, _P1),
          f"{_a_before} → {sum(int(u.amount) for u in utxos_of(c2, A))}")

    print("\nC' automatic sweep (an X scheduled job; A need not be online)")
    c2b = make_chain(os.path.join(root, "c2c"), accounts={
        _pool: {"main": "alice", "expiry_height": 10 ** 9, "key_id": _pool}})
    seed(c2b, [(A, 1000), (_P1, 300), (B, 100)])
    _r = c2b.reclaim_expired()
    check("C11 before expiry => nothing is swept", not _r["scheduled"])
    advance_days(c2b, 1)
    _r = c2b.reclaim_expired()
    check("C12 expired but inside the grace period => **still not swept** (tickets must still redeem)",
          not _r["scheduled"], str(_r.get("skipped")))
    advance_days(c2b, 90)
    c2b._fake_now_ms += 2000
    _a0 = sum(int(u.amount) for u in utxos_of(c2b, A))
    _r = c2b.reclaim_expired()
    check("C13 the grace period is over => a sweep tx is scheduled", len(_r["scheduled"]) == 1,
          str(_r["skipped"]))
    c2b.pack_block()
    check("C14 the sweep lands: the pool is empty and main gains 300",
          not utxos_of(c2b, _P1)
          and sum(int(u.amount) for u in utxos_of(c2b, A)) == _a0 + 300,
          str([(u.amount, recipient_to_json(u.addr)) for u in utxos_of(c2b, A)]))

    print("\nD per-period keys: only the key_id issued by X for this period is accepted")
    c3 = make_chain(os.path.join(root, "c3"), accounts={
        "alice~20270501~90": {"main": "alice", "expiry_height": 10 ** 6, "key_id": KID1}})
    seed(c3, [(P1, 300), (B, 500)])
    u3 = utxos_of(c3, P1)[0]
    _it = c3._decl_item(u3, B, 100, 0, offline=True)
    _old = rekey(c3, _it, f"alice~20270501~90-{IB.default_key_expiry(20)}")
    expect(lambda: c3.submit(c3._decl_tx([_old], "t")), "DECL_KEY_STALE",
           "D1 a ticket signed with the previous period key => DECL_KEY_STALE (renewal rotates the key)")
    _new = rekey(c3, _it, KID1)
    try:
        c3.submit(c3._decl_tx([_new], "t"))
        check("D2 signing with the current key_id passes", True)
    except ChainError as e:
        check("D2 signing with the current key_id passes", False, f"{e.code}: {e}")
    _iss = c3.issue_offline_key("alice~20270201~90", 10 ** 6, main="alice", prev="alice~20270501~90")
    check("D3 X issues a key: the address is the key (key_id == address) and identity_priv works",
          _iss["key_id"] == "alice~20270201~90"
          and IB.verify(bytes(c3.bls_pub), _iss["key_id"], b"m",
                        IB.sign_with_identity_priv(
                            bytes.fromhex(_iss["identity_priv"]), b"m")))
    check("D4 issuance returns a config_entry ready to drop into the config (with the prev lineage)",
          _iss["config_entry"]["alice~20270201~90"]["prev"] == "alice~20270501~90"
          and _iss["config_entry"]["alice~20270201~90"]["key_id"] == _iss["key_id"])
    try:
        c3.issue_offline_key("alice~20270501~90", 10 ** 6, main="alice")
        check("D5 an existing handle cannot be re-issued (renewal must use a new handle)", False)
    except ChainError as e:
        check("D5 an existing handle cannot be re-issued (renewal must use a new handle)",
              e.code == "OFFLINE_ACCT_EXISTS")

    print("\nE lineage: tickets of the old pool redeem against the new one (a late submission is not voided)")
    _ymd1 = time.strftime("%Y%m%d", time.gmtime())
    _ymd2 = time.strftime("%Y%m%d", time.gmtime(time.time() + 30 * 86400))
    _E1 = "alice~%s~90" % _ymd1
    _E2 = "alice~%s~90" % _ymd2
    c4 = make_chain(os.path.join(root, "c4"), accounts={
        _E1: {"main": "alice", "key_id": _E1},
        _E2: {"main": "alice", "key_id": _E2, "prev": _E1}})
    seed(c4, [(_E2.encode(), 500), (B, 100)])
    advance_days(c4, 1)
    check("E1 period 1 stops signing while period 2 is valid (the lineage is still drawable)",
          c4.offline_acct_status(_E1)["frozen"]
          and not c4.offline_acct_status(_E2)["frozen"])
    _it = c4._decl_item(utxos_of(c4, _E2.encode())[0], B, 100, 0, offline=True)
    _old_ticket = rekey(c4, _it, _E1)
    try:
        c4.submit(c4._decl_tx([_old_ticket], "t"))
        check("E2 a ticket of the old pool drawn from the new one => passes (lineage carried over)", True)
    except ChainError as e:
        check("E2 a ticket of the old pool drawn from the new one => passes (lineage carried over)", False, f"{e.code}: {e}")
    c4.pack_block()
    _it2 = c4._decl_item(utxos_of(c4, _E2.encode())[0], B, 100, 0, offline=True)
    _wrong = rekey(c4, _it2, f"bob-{KEY_EXPIRY}")
    expect(lambda: c4.submit(c4._decl_tx([_wrong], "t")), "DECL_IDENTITY",
           "E3 an unrelated subject (bob) cannot draw from alice's pool")
    _big = dict(_old_ticket)
    _big.pop("ref", None); _big.pop("input_index", None)
    _big["amount"] = 900
    expect(lambda: c4._decl_tx([_big], "t"), "INSUFFICIENT",
           "E4 a face value above the lineage balance => INSUFFICIENT (a valid signature alone is not enough)")

    print("\nF views")
    _v = c4.offline_acct_status()
    check("F1 the /offline/accounts view shows both periods and the credited balance",
          _v["count"] == 2 and all("balance" in a for a in _v["accounts"]))
    check("F2 preserve: the registry stays stably sorted by handle",
          [a["account"] for a in _v["accounts"]] == sorted([_E1, _E2]))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
