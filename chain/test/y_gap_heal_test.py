import os
import sys
import tempfile

_CHAIN_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, _CHAIN_DIR)
sys.path.insert(0, os.path.join(_CHAIN_DIR, "test"))

os.environ.setdefault("POC_ALLOW_NOPROOF", "1")
os.environ.setdefault("POC_ALLOW_SIM", "1")
os.environ["DEMO_ZKP_BACKEND"] = "python-noproof"
os.environ.setdefault("DEMO_TEE_BACKEND", "sim")
os.environ["DEMO_SIM_KEYFILE"] = os.path.join(
    tempfile.mkdtemp(prefix="poc_y_gap_"), "sim_key.json")

import _scaffold_tee_verify as T

PASS, FAIL = [], []


def check(name, cond, extra=""):
    (PASS if cond else FAIL).append(name)
    print(("  [OK] " if cond else "  [XX] ") + name + (("   " + str(extra)[:160]) if extra else ""))


def mine_and_signers(c):
    T.mint(c, "alice", 3)
    blk = T.mine(c)[0]
    tee = getattr(blk, "tee", None) or {}
    return blk.height, (tee.get("signers") or []), tee.get("refused")


def main():
    c = T.new_chain("x1")
    enc = c._tee_client().enclaves["t1"]

    T.mint(c, "alice", 1000)
    T.mine(c)
    T.mint(c, "alice", 10)
    T.mine(c)

    cur = int(enc._ycursor)
    check("A0 setup: t1 has a y prefix to lose", cur >= 0 and cur in enc._ytree, f"cursor=h{cur}")
    del enc._ytree[cur]
    check("A1 simulated loss keeps the cursor but drops its leaf", int(enc._ycursor) == cur)

    h, signers, refused = mine_and_signers(c)
    check("A2 the member heals and rejoins the signer set",
          "t1" in signers, f"h{h} signers={signers} refused={refused}")
    check("A3 its cursor is restored past the refilled height",
          int(enc._ycursor) >= h and enc.y_hash, f"cursor=h{enc._ycursor}")

    T.mint(c, "alice", 10)
    T.mine(c)
    cur = int(enc._ycursor)
    k = max(0, cur - 1)
    check("B0 setup: at least two heights to split", cur >= 1 and k in enc._ytree, f"cursor=h{cur}")
    del enc._ytree[k]
    h, signers, refused = mine_and_signers(c)
    check("B1 a mid-gap also heals (no fork false-positive on the dangling leaves)",
          "t1" in signers, f"h{h} signers={signers} refused={refused}")
    check("B2 the refilled prefix is contiguous and signed",
          int(enc._ycursor) >= h and bool(enc.y_hash), f"cursor=h{enc._ycursor}")

    print(f"\npass {len(PASS)} / fail {len(FAIL)}")
    if FAIL:
        print("failures:", FAIL)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
