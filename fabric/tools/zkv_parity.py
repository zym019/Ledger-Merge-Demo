
import copy
import json
import os
import subprocess
import sys

_DEMO_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(_DEMO_ROOT, "chain"))
os.chdir(os.path.join(_DEMO_ROOT, "chain"))

from zkcore import zkp

DIR = os.environ.get("POC_ZKV_DIR", "/tmp/zkv")
ZKV = os.environ.get("POC_ZKVCHECK", "/tmp/zkvcheck")
BASE = json.load(open(os.path.join(DIR, "proof.json")))
HDR = json.load(open(os.path.join(DIR, "header.json")))
TMP = os.path.join(DIR, "_case")
os.makedirs(TMP, exist_ok=True)


def go_verdict(proof, header):
    p = os.path.join(TMP, "p.json")
    h = os.path.join(TMP, "h.json")
    json.dump(proof, open(p, "w"))
    json.dump(header, open(h, "w"))
    r = subprocess.run([ZKV, "--proof", p, "--header", h],
                       capture_output=True, text=True)
    return r.stdout.strip() == "OK", (r.stderr or "").strip().splitlines()[-1:]


def flip_hex(s):
    s = str(s)
    if not s:
        return "00"
    last = s[-1]
    return s[:-1] + ("0" if last != "0" else "1")


def main():
    cases = []

    def add(name, proof=copy.deepcopy(BASE), header=copy.deepcopy(HDR)):
        cases.append((name, proof, header))

    add("baseline (real proof)")

    h2 = copy.deepcopy(HDR); h2["ts"] = int(h2["ts"]) + 1
    add("header ts +1 (the proof is bound to the old header)", header=h2)

    h3 = copy.deepcopy(HDR); h3["txroot"] = flip_hex(h3["txroot"])
    add("header txroot flipped", header=h3)

    h4 = copy.deepcopy(HDR); h4["chain_id"] = "x1" if h4["chain_id"] != "x1" else "x2"
    add("header chain_id swapped", header=h4)

    p1 = copy.deepcopy(BASE); p1["public_inputs"]["txroot"] = flip_hex(p1["public_inputs"]["txroot"])
    add("pub_ins.txroot flipped", proof=p1)

    p2 = copy.deepcopy(BASE)
    p2["public_inputs"]["prev_height"] = hex(int(p2["public_inputs"]["prev_height"], 16) + 1)[2:]
    add("pub_ins.prev_height +1", proof=p2)

    p3 = copy.deepcopy(BASE); p3["public_inputs"]["v"] = "05" + "0" * 62
    add("pub_ins.v out of range (not 2/3)", proof=p3)

    p4 = copy.deepcopy(BASE); p4["public_inputs"]["chain_id"] = flip_hex(p4["public_inputs"]["chain_id"])
    add("pub_ins.chain_id flipped", proof=p4)

    p5 = copy.deepcopy(BASE); p5["snark"]["circuit_digest"] = flip_hex(p5["snark"]["circuit_digest"])
    add("snark.circuit_digest flipped (different circuit)", proof=p5)

    p6 = copy.deepcopy(BASE); p6["snark"]["vk_digest"] = flip_hex(p6["snark"]["vk_digest"])
    add("snark.vk_digest flipped (different size)", proof=p6)

    p7 = copy.deepcopy(BASE); p7["snark"]["circuit_id"] = "poc_xaddr_deadbeef"
    add("snark.circuit_id renamed", proof=p7)

    p8 = copy.deepcopy(BASE); p8["snark"]["z0_hex"][11] = "01" + "0" * 62
    add("z0.tx_count != 0 (origin constraint)", proof=p8)

    p9 = copy.deepcopy(BASE); p9["snark"]["z0_hex"][5] = "00" * 32
    add("z0.txroot != empty tree root", proof=p9)

    p10 = copy.deepcopy(BASE); p10["snark"]["zn"] = list(reversed(p10["snark"]["zn"]))
    add("snark.zn order shuffled", proof=p10)

    p11 = copy.deepcopy(BASE); p11["backend"] = "bogus"
    add("unknown backend", proof=p11)

    p12 = copy.deepcopy(BASE)
    _pb = p12["snark"]["proof_b64"]
    _i = len(_pb) // 2
    p12["snark"]["proof_b64"] = _pb[:_i] + ("A" if _pb[_i] != "A" else "B") + _pb[_i + 1:]
    add("SNARK body tampered (all digests match)", proof=p12)

    import glob as _g
    _other = None
    for _f in sorted(_g.glob(os.path.join(_DEMO_ROOT, "data", "y", "data", "s*_0.json"))):
        try:
            _d = json.load(open(_f))
        except Exception:
            continue
        _pr = _d.get("proof") or {}
        _sn = _pr.get("snark") or {}
        if _pr.get("backend") == "binius64" and _sn.get("proof_b64") \
                and _sn.get("proof_b64") != BASE["snark"]["proof_b64"]:
            _other = _pr
            break
    if _other:
        add("proof of another block (header unchanged)", proof=_other)

    bad = 0
    print("%-42s %-6s %-6s" % ("case", "Python", "Go"))
    print("-" * 60)
    for name, proof, header in cases:
        py = bool(zkp.verify(proof, header))
        gv, _ = go_verdict(proof, header)
        mark = "" if py == gv else "   <- MISMATCH!"
        if py != gv:
            bad += 1
        print("%-42s %-6s %-6s%s" % (name, py, gv, mark))
    print("\n%d cases, %d disagree" % (len(cases), bad))
    return 1 if bad else 0


if __name__ == "__main__":
    raise SystemExit(main())
