import importlib.util
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
CHAIN_DIR = os.path.dirname(HERE)
sys.path.insert(0, CHAIN_DIR)

_spec = importlib.util.spec_from_file_location(
    "cci_real", os.path.join(HERE, "_scaffold_cci_real.py"))
T = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(T)

from model import auth_hash_of

x1 = T.x1
PASS, FAIL = [], []


def check(name, cond, extra=""):
    (PASS if cond else FAIL).append(name)
    print(("  [OK] " if cond else "  [XX] ") + name + (("   " + extra) if extra else ""))


def main():
    print("== setup: x1 issues an authorized transaction (mint) and produces a block ==")
    T.mint(x1, "alice", 600000)
    blk = x1.pack_block(submit_to_y=False)
    x1.tee = None
    x1._prove_and_submit_one(blk.height)
    blk = x1.blocks[blk.height]

    tx = blk.txs[0]
    print("\n== 1) the transaction object carries no spv ==")
    check("tx.auth holds only the payload (no spv)",
          "spv" not in (tx.auth or {}), f"auth keys={list((tx.auth or {}).keys())}")

    print("\n== 2) no spv in the on-disk transaction files ==")
    dd = os.path.join(T.DATA, "x1", "data")
    found = []
    for root, _dirs, files in os.walk(dd):
        for fn in files:
            if fn.endswith(".json"):
                try:
                    obj = json.load(open(os.path.join(root, fn), encoding="utf-8"))
                except Exception:
                    continue
                if isinstance(obj, dict) and "auth" in obj:
                    found.append((os.path.join(root, fn), obj["auth"]))
    check("at least one on-disk transaction file with auth is found", len(found) >= 1, f"n={len(found)}")
    bad = [f for f, a in found if "spv" in (a or {})]
    check("**no spv** in the auth of on-disk transactions", not bad, f"files containing spv={bad[:2]}")

    print("\n== 3) block-level auths carry spv (submitted to y for checking) ==")
    check("blk.auths is non-empty", len(getattr(blk, "auths", []) or []) >= 1,
          f"n={len(getattr(blk, 'auths', []) or [])}")
    a0 = (getattr(blk, "auths", []) or [{}])[0]
    check("blk.auths[0] carries spv (y needs it to check the issued amount)",
          bool((a0.get("spv") or {}).get("h_sib")),
          f"spv keys={list((a0.get('spv') or {}).keys())[:5]}")

    print("\n== 4) the chain-level cache is keyed by the authorization hash ==")
    keys = list(x1.auth_spv)
    h = auth_hash_of(tx.auth)
    from model import fq_to_hex
    check("the cache key = the authorization hash (lowercase hex)",
          fq_to_hex(h).lower() in keys, f"keys={keys}")

    print("\n== 5) the serialization output also has no spv ==")
    j = tx.to_json()
    check("no spv in the auth of Transaction.to_json()",
          "spv" not in (j.get("auth") or {}), f"auth={list((j.get('auth') or {}).keys())}")

    print(f"\npassed {len(PASS)} / failed {len(FAIL)}")
    if FAIL:
        print("failures:", FAIL)
    return 1 if FAIL else 0


if __name__ == "__main__":
    raise SystemExit(main())
