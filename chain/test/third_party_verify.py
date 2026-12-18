#!/usr/bin/env python3
import json
import os
import sys

_HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(_HERE))
_DEMO = os.path.dirname(os.path.dirname(_HERE))

import zkcore.zkp as Z
from zkcore import step_xaddr as SXA

D = sys.argv[1] if len(sys.argv) > 1 else os.path.join(_DEMO, "data", "x1")
N = int(sys.argv[2]) if len(sys.argv) > 2 else 4
ST = SXA.STATE_NAMES
CARRY = [ST.index(n) for n in ("xout_root", "xin_root", "utxo_root",
                               "balance", "next_idx")]


def le(h):
    return int.from_bytes(bytes.fromhex(h), "little")


from _mode import features as _features, skip

_FEAT = _features()
if not _FEAT["zk"]:
    skip(f"third-party independent verification (profile {_FEAT['mode']}: this profile emits no SNARK, no proof package to verify)")
    raise SystemExit(0)

prev = None
ok = True
for h in range(N):
    _hp = f"{D}/header/h{h}.json"
    if not os.path.exists(_hp):
        print(f"h{h}: no header (the chain has {h} blocks; finished at the actual count)")
        break
    hdr = json.load(open(_hp, encoding="utf-8"))
    pf = json.load(open(f"{D}/proof/h{h}.json", encoding="utf-8"))["proof"]
    v = Z.verify(pf, hdr)
    z0 = [le(x) for x in pf["snark"]["z0_hex"]]
    zn = [le(x) for x in pf["snark"]["zn"]]
    bad = [] if prev is None else [ST[i] for i in CARRY if z0[i] != prev[i]]
    print(f"h{h}: single-block verification={v!s:5s}  continuity={'OK' if not bad else 'FAIL ' + str(bad)}"
          f"  tx_count={z0[ST.index('tx_count')]} utxo={zn[2]:#014x}")
    ok &= v and not bad
    prev = zn

print("\n" + ("third-party independent verification passed (never touched y)" if ok else "FAIL: there were failures"))
sys.exit(0 if ok else 1)
