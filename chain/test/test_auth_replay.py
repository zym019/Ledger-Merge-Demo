#!/usr/bin/env python3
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
from chain import ChainError, XChain
from model import Transaction, TxOut, auth_hash_of, fq_to_hex

A = b"alice"
PASS, FAIL = [], []


def check(name, cond, extra=""):
    (PASS if cond else FAIL).append(name)
    print(("  [OK] " if cond else "  [XX] ") + name + (("   " + extra) if extra else ""))


def build_config(tmp):
    with open(os.path.join(ROOT, "config.x1.json"), encoding="utf-8") as f:
        cfg = json.load(f)
    cfg["node"].update({"id": "x1", "port": 0, "host": "127.0.0.1",
                        "bind_host": "127.0.0.1",
                        "data_root": os.path.join(tmp, "data", "x1")})
    cfg["storage"]["root"] = os.path.join(tmp, "data")
    cfg["params"]["proof_mode"] = "zk"
    cfg.pop("genesis_bal_commit", None)
    path = os.path.join(tmp, "config.test.json")
    with open(path, "w", encoding="utf-8") as f:
        json.dump(cfg, f, ensure_ascii=False, indent=2)
    return C.load(path)


def leaf_hex(auth):
    return fq_to_hex(auth_hash_of(auth)).lower()


class FakeY:

    def __init__(self, exists):
        self.exists = exists
        self.calls = []

    def __call__(self, path, obj):
        self.calls.append((path, dict(obj or {})))
        if path != "/auth":
            raise RuntimeError(f"FakeY does not implement {path}")
        if not self.exists:
            return {"exists": False, "status": "pending"}
        return {"exists": True, "status": "sealed", "auth": {}}


def make_auth(chain, amount, nonce="n1", op="mint"):
    return {"payload": {"op": op, "chain_id": chain.chain_id,
                        "amount": int(amount), "expiry_height": 80_000,
                        "nonce": nonce}}


def mint_tx(chain, amount, auth, to=A, remark="m", ts=None):
    return Transaction([], [TxOut(int(amount), to, chain.chain_id)],
                       remark, auth, chain_id=chain.chain_id,
                       ts=int(ts if ts is not None else time.time() * 1000))


def submit(chain, tx):
    try:
        chain.submit(tx)
        return None
    except ChainError as e:
        return e.code
    except Exception as e:
        return "EXC:%s:%s" % (type(e).__name__, str(e)[:60])


def main():
    root = tempfile.mkdtemp(prefix="auth_replay_")
    cfg = build_config(root)
    chain = XChain(cfg, cfg["chain_cfg"], log=lambda *_a: None)

    print("== A. not on y yet => rejected at **submit** time (fail-closed, never pooled) ==")
    _y_pending = FakeY(exists=False)
    chain.y_inproc = _y_pending
    auth0 = make_auth(chain, 1000, nonce="not-yet-1")
    t0 = mint_tx(chain, 1000, auth0, remark="pending")
    e0 = submit(chain, t0)
    check("A1 the authorization is not on y => code = AUTH_NOT_ON_Y",
          e0 == "AUTH_NOT_ON_Y", "err=%s" % e0)
    check("A2 the rejected tx never entered the pool", len(chain.mempool) == 0,
          "pool=%d" % len(chain.mempool))
    check("A3 absence is not cached (only positive results are)",
          leaf_hex(auth0) not in chain._auth_on_y_ok,
          "cache=%d" % len(chain._auth_on_y_ok))
    check("A4 /auth really was queried on y",
          any(p == "/auth" for p, _ in _y_pending.calls),
          str(_y_pending.calls[:2]))

    print("\n== B. already on y => pooled; a second tx with the same authorization => DUP_AUTH ==")
    chain.y_inproc = FakeY(exists=True)
    auth = make_auth(chain, 1000, nonce="dup-nonce-1")
    print("   auth hash = %s" % leaf_hex(auth)[:24])
    t1 = mint_tx(chain, 1000, auth, remark="first")
    e1 = submit(chain, t1)
    check("B1 the first tx enters the pool", e1 is None, "err=%s" % e1)
    check("B2 on success it is cached in _auth_on_y_ok",
          leaf_hex(auth) in chain._auth_on_y_ok)
    t2 = mint_tx(chain, 1000, auth, remark="second", ts=t1.ts + 1)
    check("B3 the two txs have different txids (otherwise this is not an auth replay test)",
          t1.txid != t2.txid, f"{t1.txid.hex()[:10]} vs {t2.txid.hex()[:10]}")
    e2 = submit(chain, t2)
    check("B4 the second is rejected (* expected DUP_AUTH, got %s)" % e2,
          e2 is not None, "err=%s" % e2)
    check("B5 code = DUP_AUTH (in-pool contention, claimed at submit time)",
          e2 == "DUP_AUTH", "err=%s" % e2)
    check("B6 still only 1 tx in the pool (the second never entered)", len(chain.mempool) == 1,
          "pool=%d" % len(chain.mempool))

    print("\n== C. that authorization is already on chain (auth_seen) => resubmitting => AUTH_REPLAY ==")
    chain.auth_seen.add(auth_hash_of(auth))
    chain.used_auth_leaves.discard(leaf_hex(auth))
    t3 = mint_tx(chain, 1000, auth, remark="after-block", ts=t1.ts + 2)
    e3 = submit(chain, t3)
    check("C1 reusing an on-chain authorization => code = AUTH_REPLAY",
          e3 == "AUTH_REPLAY", "err=%s" % e3)
    check("C2 the pool count is unchanged", len(chain.mempool) == 1,
          "pool=%d" % len(chain.mempool))

    print("\n== D. an authorization without a nonce => rejected at submit (payload integrity) ==")
    auth2 = make_auth(chain, 2000, nonce=None)
    ta = mint_tx(chain, 2000, auth2, remark="nn-a")
    ea = submit(chain, ta)
    check("D1 an authorization without a nonce is rejected", ea is not None, "err=%s" % ea)
    check("D2 code = AUTH_NONCE_MISSING (y is checked first, but that is not the reason)",
          ea == "AUTH_NONCE_MISSING", "err=%s" % ea)
    check("D3 the rejected tx never entered the pool",
          all(t.txid != ta.txid for t in chain.mempool),
          "pool=%d" % len(chain.mempool))
    auth3 = make_auth(chain, 2000, nonce="ab" * 8)
    tc = mint_tx(chain, 2000, auth3, remark="nn-c")
    ec = submit(chain, tc)
    check("D4 with the nonce added it enters the pool (control)", ec is None, "err=%s" % ec)

    print("\n== E. how the chain layer dedupes ==")
    print("   auth_seen (on-chain history) = %d entries" % len(chain.auth_seen))
    print("   used_auth_leaves (in-pool contention) = %d entries" % len(chain.used_auth_leaves))
    print("   => the only key is auth_hash, shared with the circuit AUTH_TAG / y SPENT_AUTHS / TEE used_auths")
    print("   => the nonce only guards auth_hash slot collisions at issuance and plays no part in spend-side dedup")

    print(f"\npassed {len(PASS)} / failed {len(FAIL)}")
    if FAIL:
        print("failures: ", FAIL)
    shutil.rmtree(root, ignore_errors=True)
    return 1 if FAIL else 0


if __name__ == "__main__":
    raise SystemExit(main())
