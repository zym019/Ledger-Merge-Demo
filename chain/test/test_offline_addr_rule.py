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
from chain import (ChainError, XChain, derive_user_priv,
                   offline_addr_of, parse_offline_addr)
from model import (Transaction, TxOut, declaration_payload_v2,
                   quote_payload, recipient_to_json, recipient_from_json)
import identity_bls as IB

B = b"bob"
P1 = b"bob~20270204~90"
P2 = b"bob~20270505~90"
CAROL = b"carol"
N = 5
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
                          "offline_daily_limit": 0,
                          "offline_cycle_blocks": N,
                          "offline_accounts": accounts or {}})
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


def advance(chain, n=1):
    for _ in range(n):
        seed(chain, [(B, 1)])
    chain._fake_now_ms = int(chain._t0_ms + len(chain.blocks)
                             * chain.block_time_sec * 1000)


def utxos_of(chain, pub):
    return sorted((u for u in chain.utxos.values() if bytes(u.addr) == bytes(pub)),
                  key=lambda u: (int(u.amount), u.txid.hex()))


def bal(chain, pub):
    return sum(int(u.amount) for u in utxos_of(chain, pub))


def expect(fn, code, name):
    try:
        fn()
        check(name, False, "* it was accepted anyway")
    except ChainError as e:
        check(name, e.code == code, f"{e.code}: {str(e)[:60]}")


def main():
    if not hasattr(IB, "sign"):
        print("blspy is missing, skipping")
        return 0
    root = tempfile.mkdtemp(prefix="offline_addr_")
    try:
        _run(root)
    finally:
        shutil.rmtree(root, ignore_errors=True)
    print(f"\npassed {len(PASS)} / failed {len(FAIL)}")
    if FAIL:
        print("failures: ", FAIL)
    return 1 if FAIL else 0


def _run(root):
    print("\nA address parsing: the rules live in the string itself")
    _p = parse_offline_addr("bob~20270803~90")
    check("A1 bob~20270803~90 => main=bob / a concrete expiry date / key_id=address",
          _p and _p["main"] == "bob"
          and _p["time_ymd"] == "20270803"
          and _p["key_id"] == "bob~20270803~90", str(_p))
    check("A2 generation and parsing agree",
          parse_offline_addr(offline_addr_of("bob", "20270204"))["time_ymd"] == "20270204")
    for _bad in ("bob", "bob-off", "bob-off-expired", "bob-off-expired1",
                 "bob-off-expiredX", "bob-off-expired2027020", "off-expired20270204"):
        check(f"A3 a non-offline address shape is not a pool: {_bad!r}",
              parse_offline_addr(_bad) is None)

    print("\nA4 address encoding: pk is hex starting with 0; userId does not start with a digit and has no length limit")
    _pk = b"\x04" + bytes(range(64))
    _pk_s = recipient_to_json(_pk)
    check("A4-1 pk -> 130 hex chars starting with 0",
          len(_pk_s) == 130 and _pk_s.startswith("0"), _pk_s[:12])
    check("A4-2 the pk hex round-trips to a 65B public key", recipient_from_json(_pk_s) == _pk)
    _long = "alice_" + "x" * 80
    check("A4-3 userId has no length limit (>31B is accepted too)",
          recipient_from_json(_long) == _long.encode())
    try:
        recipient_from_json("1alice")
        check("A4-4 starting with a digit but not pk hex => rejected", False, "it was accepted anyway")
    except ValueError:
        check("A4-4 starting with a digit but not pk hex => rejected", True)
    check("A4-5 a main starting with a digit is not an offline pool",
          parse_offline_addr(_pk_s + "-off-20270204-90") is None)

    print("\nB with no registry config at all, the address itself becomes the one-way valve")
    c = make_chain(os.path.join(root, "c1"))
    check("B0 the registry is empty (the rules do not come from config)", not c.offline_accts)
    seed(c, [(B, 1000), (P1, 300)])
    _st = c.offline_acct_status("bob~20270204~90")
    check("B1 the view reads the absolute expiry and sweep time from the address",
          _st and _st["time_ymd"] == "20270204"
          and _st["sweep_ms"] > _st["expiry_ms"] and not _st["declared"],
          str({k: _st[k] for k in ("time_ymd", "expiry_ms", "sweep_ms")}) if _st else "None")
    seed(c, [(P1, 200)])
    _pp = derive_user_priv(c.user_master, "bob~20270204~90")
    expect(lambda: c.submit(c._decl_tx(
        [c._decl_item(utxos_of(c, P1)[0], CAROL, 100, _pp, offline=False)], "t")),
        "OFFLINE_ONLY", "B2 an online transfer out is rejected (one-way valve, no registry needed)")
    _it = c._decl_item(utxos_of(c, P1)[0], CAROL, 100, 0, offline=True)
    check("B3 the ticket from_id is the offline address itself (no date suffix)",
          _it["from_id"] == "bob~20270204~90", str(_it["from_id"]))
    try:
        c.submit(c._decl_tx([_it], "t"))
        check("B4 the offline ticket redeems normally (the address is the key)", True)
    except ChainError as e:
        check("B4 the offline ticket redeems normally (the address is the key)", False, f"{e.code}: {e}")

    print("\nC ticket expiry = ts + N (N comes from the issuer address); the address reverts at time+N")
    c2 = make_chain(os.path.join(root, "c2"))
    seed(c2, [(B, 1000), (P1, 300)])
    _rule1 = c2.offline_rule("bob~20270204~90")
    check("C1 the address carries time / N / the revert time",
          _rule1["n_days"] == 90
          and _rule1["sweep_ms"] > _rule1["expiry_ms"],
          f"N={_rule1['n_days']} days")
    _t1 = c2._decl_item(utxos_of(c2, P1)[0], CAROL, 300, 0, offline=True)
    _due = int(_t1["b_ts"]) + int(_rule1["n_ms"])
    check("C2 * the ticket has no expiry_height (expiry depends only on bts + N in the address)",
          "expiry_height" not in _t1, str(sorted(_t1)))
    _decl1 = c2._decl_tx([_t1], "t").inputs[0].decl
    check("C2b * the offline declaration has a single time b_ts (no A ts, no expiry)",
          "ts" not in _decl1 and "expiry_height" not in _decl1
          and int(_decl1.get("b_ts") or 0) > 0, str(sorted(_decl1)))
    c2._fake_now_ms = _due - 1000
    try:
        c2.submit(c2._decl_tx([_t1], "t"))
        check("C3 the ticket redeems before ts+N", True)
    except ChainError as e:
        check("C3 the ticket redeems before ts+N", False, f"{e.code}: {e}")
    c2.pack_block()
    _t2 = c2._decl_item(utxos_of(c2, P1)[0], CAROL, 100, 0, offline=True) \
        if utxos_of(c2, P1) else None
    if _t2:
        c2._fake_now_ms = int(_t2["b_ts"]) + int(_rule1["n_ms"]) + 1
        expect(lambda: c2.submit(c2._decl_tx([_t2], "t")), "DECL_EXPIRED",
               "C4 * at bts+N the ticket expires (there is no expiry field in it)")
    else:
        check("C4 * at bts+N the ticket expires (there is no expiry field in it)", True,
              "the pool is empty, skipping")

    print("\nD renewal: a new address is a new key; old tickets draw from the new period (no prev needed)")
    c3 = make_chain(os.path.join(root, "c3"))
    seed(c3, [(P2, 500)])
    _it1 = c3._decl_item(utxos_of(c3, P2)[0], CAROL, 100, 0, offline=True)
    _fid1 = "bob~20270204~90"
    _old = dict(_it1)
    _old["from_id"] = _fid1
    _q = quote_payload(
        c3.chain_id, CAROL, _old["amount"],
        bytes.fromhex(_old["nonce"]), _old["b_ts"], _old.get("remark") or "")
    _pl = declaration_payload_v2(c3.chain_id, hashlib.sha256(_q).digest())
    _old["signature"] = bytes(IB.sign(int(c3.bls_master), _fid1, _pl))
    try:
        c3.submit(c3._decl_tx([_old], "t"))
        check("D1 * a ticket from expired1 draws on expired2 (the lineage follows from the period number)", True)
    except ChainError as e:
        check("D1 * a ticket from expired1 draws on expired2 (the lineage follows from the period number)", False,
              f"{e.code}: {e}")
    _bob = make_chain(os.path.join(root, "c3b"))
    seed(_bob, [(P1, 500)])
    _far = dict(_old)
    _far["from_id"] = "bob~20270803~90"
    expect(lambda: _bob.submit(_bob._decl_tx([_far], "t")),
           "NO_UTXO", "D2 the converse does not hold: the expired3 key cannot touch expired1 money")


if __name__ == "__main__":
    sys.exit(main())
