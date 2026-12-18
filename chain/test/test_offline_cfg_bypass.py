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
                   parse_offline_addr)
from model import Transaction, TxOut, recipient_to_json
import identity_bls as IB

A, B = b"alice", b"bob"
P1 = b"alice~20270204~90"
P1_NAME = "alice~20270204~90"
KID1 = P1_NAME
PASS, FAIL = [], []


def check(name, cond, extra=""):
    (PASS if cond else FAIL).append(name)
    print(("  [OK] " if cond else "  [XX] ") + name + (("   " + extra) if extra else ""))


def build_config(tmp, data_root, accounts=None, **params):
    os.makedirs(tmp, exist_ok=True)
    with open(os.path.join(ROOT, "config.x1.json"), encoding="utf-8") as f:
        cfg = json.load(f)
    cfg["node"].update({"id": "x1", "port": 0, "host": "127.0.0.1",
                        "bind_host": "127.0.0.1",
                        "data_root": os.path.join(data_root, "x1")})
    cfg["storage"]["root"] = data_root
    cfg["params"]["proof_mode"] = "zk"
    cfg["params"].update({"offline_max_amount": 0, "offline_min_balance": 0,
                          "offline_daily_limit": 0,
                          "offline_cycle_blocks": 3})
    cfg["params"].pop("offline_accounts", None)
    if accounts is not None:
        cfg["params"]["offline_accounts"] = accounts
    cfg["params"].update(params)
    cfg.pop("genesis_bal_commit", None)
    path = os.path.join(tmp, "config.test.json")
    with open(path, "w", encoding="utf-8") as f:
        json.dump(cfg, f, ensure_ascii=False, indent=2)
    return C.load(path)


def make_chain(tmp, data_root, accounts=None, **params):
    cfg = build_config(tmp, data_root, accounts=accounts, **params)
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
        seed(chain, [(A, 1)])
    chain._fake_now_ms = int(chain._t0_ms + len(chain.blocks)
                             * chain.block_time_sec * 1000)


def utxos_of(chain, pub):
    return sorted((u for u in chain.utxos.values() if bytes(u.addr) == bytes(pub)),
                  key=lambda u: (int(u.amount), u.txid.hex()))


def bal(chain, pub):
    return sum(int(u.amount) for u in utxos_of(chain, pub))


def verdict(chain, u, to, amount, priv, offline=False):
    it = chain._decl_item(u, to, amount, priv, offline=offline)
    tx = chain._decl_tx([it], "t")
    if not offline:
        ti = next(i for i in tx.inputs
                  if bytes(i.signer_pubkey) == bytes(u.addr))
        ti.decl = None
        ti.sign(priv, tx)
    try:
        chain.submit(tx)
        return ("ok", "")
    except ChainError as e:
        return (e.code, str(e)[:70])


def main():
    if not hasattr(IB, "sign"):
        print("blspy is missing, skipping")
        return 0
    root = tempfile.mkdtemp(prefix="cfg_bypass_")
    try:
        _run(root)
    finally:
        shutil.rmtree(root, ignore_errors=True)
    print(f"\npassed {len(PASS)} / failed {len(FAIL)}")
    if FAIL:
        print("failures: ", FAIL)
    return 1 if FAIL else 0


def _run(root):
    print("\n1) delete the config entry => still rejected (the rules come from the address, not the config)")
    d1 = os.path.join(root, "d1")
    c = make_chain(os.path.join(root, "t1a"), d1, accounts={
        P1_NAME: {"main": "alice", "expiry_height": 10 ** 6,
                  "key_id": KID1}})
    seed(c, [(A, 1000), (P1, 300)])
    _pp = derive_user_priv(c.user_master, P1_NAME)
    _v, _e = verdict(c, utxos_of(c, P1)[0], B, 100, _pp)
    check("A1 with a config entry => an online transfer out is rejected (baseline)",
          _v == "OFFLINE_ONLY", f"{_v}: {_e}")
    _h_before = len(c.blocks)
    _e1 = c.offline_acct_status(P1_NAME)["expiry_ms"]

    c2 = make_chain(os.path.join(root, "t1b"), d1, accounts=None)
    check("A2 the same block history: the height agrees (still the same chain)",
          len(c2.blocks) == _h_before, f"{len(c2.blocks)} vs {_h_before}")
    _st2 = c2.offline_acct_status(P1_NAME)
    check("A3 * with the config gone it is still an offline pool: E comes from the period x N (no config needed)",
          _st2 is not None
          and _st2["expiry_ms"] == parse_offline_addr(P1_NAME)["expiry_ms"]
          and not _st2["declared"],
          f"exp in config={_e1} / exp without config={_st2['expiry_ms'] if _st2 else None}")
    _pp2 = derive_user_priv(c2.user_master, P1_NAME)
    _v, _e = verdict(c2, utxos_of(c2, P1)[0], B, 100, _pp2)
    check("A4 * the same transfer: still rejected with the config gone (the valve was not opened)",
          _v == "OFFLINE_ONLY", f"{_v}: {_e}")


    print("\n2) registering a user under someone else's pool => refuses to start (ownership cannot be taken)")
    d2 = os.path.join(root, "d2")
    c3 = make_chain(os.path.join(root, "t2a"), d2)
    seed(c3, [(B, 500), (A, 1)])
    _bp = derive_user_priv(c3.user_master, "bob")
    _v, _e = verdict(c3, utxos_of(c3, B)[0], A, 100, _bp)
    check("B1 unregistered => bob transfers online normally (baseline)", _v == "ok", f"{_v}: {_e}")
    c3.pack_block()

    try:
        make_chain(os.path.join(root, "t2bad"), d2, accounts={
            "bob": {"main": "alice", "expiry_height": 10 ** 6,
                    "key_id": "bob"}})
        check("B2 * registering bob under alice's pool => refuses to start (prefix check)", False,
              "it was accepted anyway")
    except ChainError as e:
        check("B2 * registering bob under alice's pool => refuses to start (prefix check)",
              e.code == "OFFLINE_ACCT_CFG", str(e)[:60])

    c4 = make_chain(os.path.join(root, "t2b"), d2)
    _bob_off = b"bob~20260101~90"
    check("B3 with no config, bob-off-expired1 is still an offline pool (the address is the rule)",
          c4.offline_acct_status("bob~20260101~90") is not None)
    seed(c4, [(_bob_off, 500)])
    _bp2 = derive_user_priv(c4.user_master, "bob~20260101~90")
    _v, _e = verdict(c4, utxos_of(c4, _bob_off)[0], A, 100, _bp2)
    check("B4 * an online transfer out of the pool is rejected (address rule, config irrelevant)",
          _v == "OFFLINE_ONLY", f"{_v}: {_e}")
    _v, _e = verdict(c4, utxos_of(c4, _bob_off)[0], _bob_off, 400, _bp2)
    check("B5 even a self-to-self transfer is rejected (it may consolidate but not leave)",
          _v == "OFFLINE_ONLY", f"{_v}: {_e}")

    d3 = os.path.join(root, "d3")
    c5 = make_chain(os.path.join(root, "t3a"), d3)
    seed(c5, [(_bob_off, 500)])
    advance(c5, 5)
    check("B6 after sweep (E+N) the pool can be swept back",
          c5.offline_acct_status("bob~20260101~90")["sweepable"])
    _a0, _b0 = bal(c5, A), bal(c5, B)
    _bp5 = derive_user_priv(c5.user_master, "bob~20260101~90")
    _v, _e = verdict(c5, utxos_of(c5, _bob_off)[0], B, 500, _bp5)
    c5.pack_block()
    check("B7 * the sweep goes to main=bob (the prefix constraint keeps it with the owner)",
          _v == "ok" and bal(c5, B) == _b0 + 500 and bal(c5, A) == _a0,
          f"{_v} alice {_a0}→{bal(c5, A)} bob {_b0}→{bal(c5, B)}")

    print("\n3) the same block history with two configs => the **same** verdict (no more forks)")
    d4 = os.path.join(root, "d4")
    c6 = make_chain(os.path.join(root, "t4a"), d4, accounts={
        P1_NAME: {"main": "alice", "expiry_height": 10 ** 6,
                  "key_id": KID1}})
    seed(c6, [(A, 1000), (P1, 300)])
    c6.pack_block()
    sa, sb = os.path.join(root, "nodeA"), os.path.join(root, "nodeB")
    shutil.copytree(d4, sa)
    shutil.copytree(d4, sb)
    na = make_chain(os.path.join(root, "t4b"), sa, accounts={
        P1_NAME: {"main": "alice", "expiry_height": 10 ** 6,
                  "key_id": KID1}})
    nb = make_chain(os.path.join(root, "t4c"), sb, accounts=None)
    check("C1 both nodes agree on the height (the same history)",
          len(na.blocks) == len(nb.blocks) > 0,
          f"{len(na.blocks)} / {len(nb.blocks)}")
    check("C2 both nodes agree on utxo_root (the same ledger state)",
          na._utxo_tree() == nb._utxo_tree())

    _ts = int(time.time() * 1000)

    def _same_tx(chain):
        _p = derive_user_priv(chain.user_master, P1_NAME)
        it = chain._decl_item(utxos_of(chain, P1)[0], B, 100, _p, offline=False,
                              ts=_ts)
        return chain._decl_tx([it], "t", ts=_ts)

    ta, tb = _same_tx(na), _same_tx(nb)
    check("C3 both nodes build the same tx (same txid)",
          ta.txid == tb.txid, ta.txid.hex()[:16])
    _va = _vb = None
    try:
        na.submit(ta)
        _va = "ok"
    except ChainError as e:
        _va = e.code
    try:
        nb.submit(tb)
        _vb = "ok"
    except ChainError as e:
        _vb = e.code
    check("C4 ** different configs but the **same** verdict => no forking (the rules come from the address)",
          _va == _vb == "OFFLINE_ONLY", f"A={_va} B={_vb}")

    print("\n4) clearing the override table => the verdict is unchanged (`offline_rule` falls back to address parsing)")
    na.offline_accts.clear()
    _v, _e = verdict(na, utxos_of(na, P1)[0], B, 100,
                     derive_user_priv(na.user_master, P1_NAME))
    check("D1 still rejected after clearing the dict (the valve depends on no dictionary)",
          _v == "OFFLINE_ONLY", f"{_v}: {_e}")


if __name__ == "__main__":
    sys.exit(main())
