import json
import os
import sys
import tempfile

_HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(_HERE)
DEMO = os.path.dirname(ROOT)
sys.path.insert(0, ROOT)
os.environ.setdefault("DEMO_CONFIG", os.path.join(DEMO, "config.y.json"))
os.environ["DEMO_SIM_KEYFILE"] = os.path.join(
    tempfile.mkdtemp(prefix="poc_tee_hard_"), "sim_key.json")

import config as C

PASS, FAIL = [], []


def check(name, cond, extra=""):
    (PASS if cond else FAIL).append(name)
    print(("  [OK] " if cond else "  [XX] ") + name
          + (("   " + extra) if extra else ""))


with open(os.path.join(DEMO, "config.y.json"), encoding="utf-8") as fh:
    RAW = json.load(fh)

_orig_tee_cfg = C.tee_cfg
C.tee_cfg = lambda: {"threshold": {"t": 2, "n": 4,
                                   "members": ["t1", "t2", "t3", "t4"]},
                     "backend": "http"}
try:
    C.load(os.path.join(DEMO, "config.y.json"))
    check("negative: t=2 / n=4 must refuse to start", False, "it passed anyway")
except ValueError as e:
    check("negative: t=2 / n=4 must refuse to start", "invalid BFT parameters" in str(e), str(e)[:90])
finally:
    C.tee_cfg = _orig_tee_cfg

try:
    _cfg = C.load(os.path.join(DEMO, "config.y.json"))
    check("positive: t=3 / n=4 loads normally",
          int(_cfg["tee"]["t"]) == 3 and int(_cfg["tee"]["n"]) == 4)
except Exception as e:
    check("positive: t=3 / n=4 loads normally", False, f"{type(e).__name__}: {e}")

_src = open(os.path.join(ROOT, "chain.py"), encoding="utf-8").read()
_i = _src.index("advisory=True")
_j = _src.index("_tee_rep = self._tee_client().attest_block", _i)
_seg = "\n".join(line for line in _src[_i:_j].splitlines()
                 if not line.lstrip().startswith("#"))
check("positive: an advisory self-check failure no longer calls _note_prove_failure (warning only)",
      "_note_prove_failure" not in _seg)

from enclave_core import SgxEnclave, TeeError

enc = object.__new__(SgxEnclave)
enc._ytree = {}
enc._ycursor = -1
enc.y_pubkey = bytes.fromhex(RAW["y"]["pubkey"])
_seg_y = [[0, {"chain_id": "y", "height": 0, "prev": "00" * 32,
               "root_y": "00" * 32, "ts": 1}, "00" * 64]]
_rejected = False
try:
    enc._apply_y_chain(_seg_y)
except TeeError:
    _rejected = True
check("negative: an invalid y-segment signature => rejected, and _ytree/_ycursor are not advanced",
      _rejected and enc._ytree == {} and enc._ycursor == -1,
      f"tree={enc._ytree} cursor={enc._ycursor}")

print("\nresult: %d passed / %d failed" % (len(PASS), len(FAIL)))
sys.exit(1 if FAIL else 0)
