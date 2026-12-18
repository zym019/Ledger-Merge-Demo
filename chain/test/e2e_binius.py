
import base64
import os
import sys
import time

_CHAIN_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, _CHAIN_DIR)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from model import fq_str
from zkcore.hashing import blake3_hash
from zkcore import step_xaddr as SXA
from zkcore import zk_export as ZE
from zkcore import hashing as _H

import e2e_xaddr as E2E


def _i(v):
    return int(v) if v is not None else 0


def final_state(z0, vals_list, trees, chain_id="x1"):
    xo_f, xi_f, ut_f = trees
    bal_plain = int(z0[3]) if int(z0[3]) < (1 << 64) else 0
    bal_plain = _i(vals_list[0].get("bal_plain"))
    salt = _i(vals_list[0].get("bal_salt"))
    bal = bal_plain
    txids = []
    hash_y, height_y = int(0), 0
    auth_acc = int(0)
    mint, burn = 0, 0
    nuc = 0
    for v in vals_list:
        g = lambda n: _i(v.get(n))
        bal += g("xin_amt_0") if g("xin_en_0") else 0
        bal -= g("xout_amt_0") if g("xout_en_0") else 0
        if g("auth_en"):
            if g("auth_burn"):
                bal -= g("auth_amt")
                burn += g("auth_amt")
            else:
                bal += g("auth_amt")
                mint += g("auth_amt")
            auth_acc = blake3_hash([auth_acc, v["auth_hash"]])
        if g("xin_en_0") or g("auth_en"):
            yh = g("yb_h_0")
            if yh >= height_y:
                height_y = yh
                hash_y = blake3_hash([v["yb_c_0"], v["yb_h_0"], v["yb_p_0"],
                                      v["yb_r_0"], v["yb_t_0"]])
        nuc += g("uc_en_0") + g("uc_en_1")
        txids.append(v["txid_self"])
    _ts = _i(vals_list[0].get("block_ts"))
    _h = _i(vals_list[0].get("height"))
    zn = {
        "xout_root": xo_f["root"], "xin_root": xi_f["root"], "auth_root": xo_f["root"], "utxo_root": ut_f["root"],
        "balance": blake3_hash([int(bal), int(salt)]),
        "v": int(2 if bal > 0 else 3),
        "txroot": SXA.tx_tree_root([int(t) for t in txids]),
        "tree_y": z0[SXA.STATE_NAMES.index("tree_y")],
        "hash_y": hash_y, "height_y": int(height_y),
        "chain_id": fq_str(chain_id),
        "next_idx": int(int(z0[SXA.STATE_NAMES.index("next_idx")]) + nuc),
        "tx_count": int(len(vals_list)), "auth_acc": auth_acc,
        "auth_mint_sum": int(mint), "auth_burn_sum": int(burn),
        "block_hash": blake3_hash([
            int(z0[SXA.STATE_NAMES.index("chain_id")]),
            _h,
            int(z0[SXA.STATE_NAMES.index("block_hash")]),
            SXA.tx_tree_root([int(t) for t in txids]), int(_ts)]),
        "prev_height": _h,
        "prev_ts": int(_ts),
    }
    return [zn[nm] for nm in SXA.STATE_NAMES], bal


def main():
    exe = ZE.require_exe(os.environ.get("ZK_EXE") or "")
    z0, vals_all, steps_in, trees_all = E2E.build_block()
    k = len(vals_all)
    for i, a in enumerate(sys.argv):
        if a == "--steps":
            k = int(sys.argv[i + 1])
    vals_list = vals_all[:k]
    trees = steps_in[k] if k < len(steps_in) else trees_all
    if k < len(vals_all):
        steps_in_tail = steps_in
        trees = steps_in_tail[k]
    zn, bal = final_state(z0, vals_list, trees)
    zn_hex = [ZE._hex32(int(x)) for x in zn]
    print(f"[zn] final balance in clear={bal}  tx_count={len(vals_list)}  "
          f"xout={int(trees[0]['root']) % 10**8}…")

    payload = ZE.export_block(vals_list, z0, zn_hex, circuit_id="xaddr_e2e_binius")
    _states = []
    for _k in range(1, len(vals_list) + 1):
        _tr = steps_in[_k] if _k < len(steps_in) else trees_all
        _s, _bal = final_state(z0, vals_list[:_k], _tr)
        _states.append([ZE._hex32(int(x)) for x in _s])
    payload["states"] = _states
    payload["chip"] = True
    print(f"[export] steps={payload['num_steps']} params={payload['params']}")

    t0 = time.time()
    proof = ZE.cli_prove(exe, payload)
    dt = time.time() - t0
    print(f"[prove] ok={proof.get('ok')} msg={proof.get('msg')} ({dt:.1f}s)")
    if not proof.get("ok"):
        print(proof)
        return 1
    if [int.from_bytes(bytes.fromhex(h), "little") for h in proof["zn"]] != \
       [int.from_bytes(bytes.fromhex(h), "little") for h in zn_hex]:
        print("FAIL: the returned zn differs from the local one")
        return 1

    t0 = time.time()
    ver = ZE.cli_verify(exe, proof["proof_b64"], "", payload["z0"],
                        proof["num_steps"],
                        circuit_id=payload["circuit_id"],
                        circuit_digest=proof.get("circuit_digest") or "",
                        vk_digest=proof.get("vk_digest") or "",
                        zn=zn_hex)
    print(f"[verify] ok={ver.get('ok')} msg={ver.get('msg')} ({time.time()-t0:.1f}s)")
    if not ver.get("ok"):
        return 1
    print(f"[proof] {len(proof['proof_b64']) * 3 // 4 // 1024} KB, "
          f"circuit_digest={proof['circuit_digest'][:16]}…")

    if "--tamper" in sys.argv:
        bad = list(payload["z0"])
        bad[SXA.STATE_NAMES.index("utxo_root")] = ZE._hex32(
            int(z0[SXA.STATE_NAMES.index("utxo_root")]) ^ 1)
        ver2 = ZE.cli_verify(exe, proof["proof_b64"], "", bad, proof["num_steps"],
                             circuit_id=payload["circuit_id"],
                             circuit_digest=proof.get("circuit_digest") or "",
                             vk_digest=proof.get("vk_digest") or "",
                             zn=zn_hex)
        print(f"[tamper] ok={ver2.get('ok')} msg={str(ver2.get('msg'))[:80]}")
        if ver2.get("ok"):
            print("FAIL: verification still passed after tampering with z0")
            return 1
        print("[tamper] rejected as expected")

        _raw = bytearray(base64.b64decode(proof["proof_b64"]))
        _raw[len(_raw) // 2] ^= 0x01
        ver3 = ZE.cli_verify(exe, base64.b64encode(bytes(_raw)).decode(),
                             "", payload["z0"], proof["num_steps"],
                             circuit_id=payload["circuit_id"],
                             circuit_digest=proof.get("circuit_digest") or "",
                             vk_digest=proof.get("vk_digest") or "",
                             zn=zn_hex)
        print(f"[tamper-proof] ok={ver3.get('ok')} msg={str(ver3.get('msg'))[:80]}")
        if ver3.get("ok"):
            print("FAIL: verification still passed after tampering with proof bytes")
            return 1
        print("[tamper-proof] rejected as expected")

    print("\nbinius64 + %s end-to-end passed (intra / CCO / CCI)" % _H.HASH_TAG)
    return 0


if __name__ == "__main__":
    sys.exit(main())
