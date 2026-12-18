import copy
import json
import os
import subprocess
import sys
import tempfile

_HERE = os.path.dirname(os.path.abspath(__file__))
_CHAIN = os.path.dirname(_HERE)
sys.path.insert(0, _CHAIN)
sys.path.insert(0, _HERE)

import e2e_xaddr as E2E
import e2e_binius as EB
from zkcore import step_xaddr as SXA
from zkcore import zk_export as ZE
from zkcore import zk_binius as ZB
from zkcore.merkle import build_tree_sparse
from zkcore.hashing import blake3_hash

EXE = ZE._default_exe()
ARGS = ZB.exe_params()


def g(v, n):
    return int(v.get(n, 0) or 0)


def _txid_of(st):
    n_in = g(st, "xin_en_0") + g(st, "us_en_0") + g(st, "us_en_1")
    n_out = g(st, "uc_en_0") + g(st, "uc_en_1") + g(st, "xout_en_0")
    elems = [g(st, "tx_chain"), n_in, n_out,
             g(st, "us_txid_0") ^ g(st, "xin_ref_0"),
             g(st, "us_idx_0") + g(st, "xin_idx_0"),
             g(st, "us_src_0") ^ g(st, "xin_src_0"),
             g(st, "us_txid_1"), g(st, "us_idx_1"), g(st, "us_src_1"),
             g(st, "uc_amt_0"), g(st, "uc_pub_0"), g(st, "uc_dst_0"),
             g(st, "uc_amt_1"), g(st, "uc_pub_1"), g(st, "uc_dst_1"),
             g(st, "xout_amt_0"), g(st, "xout_pub_0"), g(st, "xout_dst_0"),
             g(st, "tx_ts"), g(st, "auth_hash")]
    return int(blake3_hash([int(x) for x in elems]))


def _rebuild_utxo(before, st, new_txid):
    leaves = dict(before[2]["leaves"])
    for j in (0, 1):
        if g(st, f"uc_en_{j}"):
            key = int(SXA.utxo_key_of(new_txid, g(st, f"uc_idx_{j}"),
                                      g(st, f"uc_amt_{j}")))
            leaves[g(st, f"uc_slot_{j}")] = key
    return (TREES[0], TREES[1], build_tree_sparse(leaves, SXA.DEPTH))


def prove(vals_list, trees, tag):
    zn, _bal = EB.final_state(E2E_z0, vals_list, trees)
    zn_hex = [ZE._hex32(int(x)) for x in zn]
    payload = ZE.export_block(vals_list, E2E_z0, zn_hex, circuit_id="mustzero")
    td = tempfile.mkdtemp(prefix="mz_")
    pp = os.path.join(td, "p.json")
    out = os.path.join(td, "pf.json")
    with open(pp, "w", encoding="utf-8") as f:
        json.dump(payload, f)
    r = subprocess.run([EXE, "prove", "--payload", pp, "--out", out] + ARGS,
                       capture_output=True, text=True, timeout=1800)
    if os.path.isfile(out):
        pf = json.load(open(out))
    else:
        pf = {"ok": False, "msg": (r.stdout or "")[-300:] + (r.stderr or "")[-300:]}
    return pf, payload, zn_hex, td


def ok_case():
    pf, payload, zn_hex, td = prove(VALS, TREES, "baseline")
    if not pf.get("ok"):
        return False, f"the baseline proof failed: {str(pf.get('msg'))[:160]}"
    vp = os.path.join(td, "v.json")
    pfp = os.path.join(td, "pf2.json")
    with open(pfp, "w", encoding="utf-8") as f:
        json.dump({"ok": True, "circuit_id": "mustzero",
                   "circuit_digest": pf.get("circuit_digest", ""),
                   "vk_digest": pf.get("vk_digest", ""),
                   "num_steps": len(VALS), "proof_b64": pf.get("proof_b64", ""),
                   "zn": zn_hex}, f)
    with open(vp, "w", encoding="utf-8") as f:
        json.dump({"circuit_id": "mustzero", "z0": payload["z0"], "zn": zn_hex,
                   "num_steps": len(VALS)}, f)
    r2 = subprocess.run([EXE, "verify", "--proof", pfp, "--payload", vp] + ARGS,
                        capture_output=True, text=True, timeout=1800)
    try:
        ver = json.loads(r2.stdout)
    except Exception:
        ver = {"ok": None, "msg": (r2.stdout or "")[-200:]}
    return bool(ver.get("ok")), str(ver.get("msg"))[:160]


def bad_case(name, mutate, trees_fn=None):
    v = copy.deepcopy(VALS)
    st = v[TARGET]
    mutate(st)
    trees = trees_fn(st) if trees_fn else TREES
    pf, _payload, _zn, _td = prove(v, trees, name)
    return (not pf.get("ok")), str(pf.get("msg"))[:160]


E2E_z0, VALS, STEPS_IN, TREES_ALL = E2E.build_block()
TARGET = len(VALS) - 1
TREES = STEPS_IN[len(VALS)] if len(VALS) < len(STEPS_IN) else TREES_ALL
assert g(VALS[TARGET], "uc_en_1") == 0, "this case needs a step where the 2nd output slot is disabled"


def main():
    print(f"[cfg] depths={ZB.depths_csv()}  steps={len(VALS)}  target step={TARGET}")
    res = []
    ok, msg = ok_case()
    print(f"[1] baseline (honest witness)       prove+verify={ok}  {msg}")
    res.append(ok)

    ok, msg = bad_case("uc_slot_1",
                       lambda st: st.__setitem__("uc_slot_1", 0xDEADBEEF))
    print(f"[2] junk in uc_slot_1 (disabled)   rejected={ok}  {msg}")
    res.append(ok)

    ok, msg = bad_case("us_amt_1",
                       lambda st: st.__setitem__("us_amt_1", (1 << 48) - 1))
    print(f"[3] junk in us_amt_1 (disabled)    rejected={ok}  {msg}")
    res.append(ok)

    def _malleate(st):
        st["uc_pub_1"] = 0x99AABBCCDDEEFF01

    def _trees(st):
        nt = _txid_of(st)
        st["txid_self"] = nt
        for j in (0, 1):
            if g(st, f"uc_en_{j}"):
                st[f"uc_txid_{j}"] = nt
        if g(st, "xout_en_0"):
            st["xout_txid_0"] = nt
        return _rebuild_utxo(STEPS_IN[TARGET], st, nt)

    ok, msg = bad_case("uc_pub_1+txid", _malleate, _trees)
    print(f"[4] junk uc_pub_1 + recomputed txid rejected={ok}  {msg}")
    res.append(ok)

    bad = [i + 1 for i, r in enumerate(res) if not r]
    print("\nresult: ", "all as expected" if not bad else f"FAIL step {bad} did not behave as expected")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
