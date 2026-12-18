import json
import os
import sys

_CHAIN_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_DEMO_DIR = os.path.dirname(_CHAIN_DIR)

BASE = sys.argv[1] if len(sys.argv) > 1 else os.path.join(_DEMO_DIR, "data", "y")
print("=" * 70)
print("y data dir:", BASE)

hd = os.path.join(BASE, "header")
dd = os.path.join(BASE, "data")

heads = sorted(f for f in os.listdir(hd) if f.endswith(".json"))
bs = sorted(f for f in os.listdir(dd) if f.startswith("b"))
ss = sorted(f for f in os.listdir(dd) if f.startswith("s"))
others = sorted(f for f in os.listdir(dd)
                if not (f.startswith("b") or f.startswith("s")))
print(f"  block headers {len(heads)}: {heads}")
print(f"  ledger b files {len(bs)}: {bs}")
print(f"  proof s files {len(ss)}: {ss}")
_auths = [f for f in others if f.startswith("auth")]
_unrecognized = [f for f in others if not f.startswith("auth")]
if _auths:
    print(f"  authorization leaf records {len(_auths)}: {_auths}")

ok = True
if _unrecognized:
    print(f"  !! unrecognized extra files: {_unrecognized}")
    ok = False
sset = set(ss)
for b in bs:
    if ("s" + b[1:]) not in sset:
        print(f"  !! missing paired proof: {b} -> s{b[1:]}")
        ok = False
print("  1) b/s pairing: ", "OK" if ok else "FAIL")

for b in bs:
    sp = os.path.join(dd, "s" + b[1:])
    if not os.path.exists(sp):
        continue
    bo = json.load(open(os.path.join(dd, b), encoding="utf-8"))
    so = json.load(open(sp, encoding="utf-8"))
    bh = (bo.get("header") or {})
    same = (bh.get("chain_id") == so.get("chain_id")
            and int(bh.get("height", -1)) == int(so.get("height", -2)))
    if not same:
        print(f"  !! {b}  and its paired proof point to different source blocks: b.header="
              f"({bh.get('chain_id')},h{bh.get('height')}) != s="
              f"({so.get('chain_id')},h{so.get('height')})")
        ok = False
print("  1b) b/s point to the same source block (chain+height match): ", "OK" if ok else "FAIL")

for h in heads:
    o = json.load(open(os.path.join(hd, h), encoding="utf-8"))
    if not o.get("root_y"):
        print(f"  !! {h} is missing root_y (it should be inlined in the y header)")
        ok = False
print("  2) inclusion root root_y inlined and complete: ", "OK" if ok else "FAIL")

sys.path.insert(0, _CHAIN_DIR)
os.environ.setdefault("DEMO_CONFIG", os.path.join(_DEMO_DIR, "config.y.json"))
import config as C
from model import y_block_header_hash_hex
for h in heads:
    o = json.load(open(os.path.join(hd, h), encoding="utf-8"))
    core = {k: o[k] for k in ("chain_id", "height", "prev", "root_y", "ts")}
    calc = y_block_header_hash_hex(core)
    good = calc == o["hash"]
    ok &= good
    print(f"  3) {h} hash self-consistent (incl. root_y commitment): {good}  (prev={o['prev'][:12]}...)")

for s in ss:
    rec = json.load(open(os.path.join(dd, s), encoding="utf-8"))
    pr = rec.get("proof") or {}
    pub_ins = pr.get("public_inputs") or {}
    good = bool(pub_ins) and "xout_root" in pub_ins and "utxo_root" in pub_ins
    ok &= good
    print(f"  4) {s} carries a complete proof: {good}  chain={rec.get('chain_id')} h={rec.get('height')} "
          f"tee={'yes' if rec.get('tee') else 'no'}")

_B_FIELDS = {"header", "x_header_hash", "chain_url", "auth_hashes", "auth_nonces"}
for b in bs:
    e = json.load(open(os.path.join(dd, b), encoding="utf-8"))
    good = set(e.keys()) == _B_FIELDS and "proof" not in e and "tee" not in e
    ok &= good
    if not good:
        print(f"  !! {b} has wrong fields: {sorted(e.keys())}")
print("  5) b files store only {header,x_header_hash,chain_url,auth_hashes,auth_nonces} (no proof/tee): ",
      "OK" if ok else "FAIL")

print("=" * 70)
print("overall: ", "ALL PASSED" if ok else "PROBLEMS FOUND")
