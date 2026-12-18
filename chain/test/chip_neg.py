import json, os, subprocess, sys, tempfile

TEST = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(TEST))
sys.path.insert(0, TEST)
os.environ["ZK_DEPTHS"] = "8,8,12,8,8"
from zkcore import zk_export as _ZE
EXE = _ZE._default_exe()
KEEP = tempfile.mkdtemp(prefix="zkneg_")

env = dict(os.environ, KEEP_DIR=KEEP)
r = subprocess.run([sys.executable, os.path.join(TEST, "chip_1024.py"), "256", "1", "128"],
                   cwd=TEST, env=env, capture_output=True, text=True, timeout=1800)
print(r.stdout.strip()[-400:])
if '"ok":true' not in r.stdout.replace(" ", ""):
    sys.exit("the baseline did not pass, negative cases are meaningless")

P = json.load(open(os.path.join(KEEP, "p.json")))
F = json.load(open(os.path.join(KEEP, "proof.json")))
print(f"[baseline] chunks={len(F['chunks'])} mode={F['mode']}")
assert len(F["chunks"]) == 2


from zkcore import zk_binius as _ZB


def _digest_ok(proof):
    try:
        cid = proof["circuit_id"]
        n = int(proof["num_steps"])
        nk = int(proof.get("n_chips") or 0) or 1
        chunks = proof.get("chunks") or []
        if not chunks:
            ma, ca = _ZB.cli_stats_chip(EXE, n, nk)
            return proof.get("vk_digest") == _ZB.vk_digest_chip(cid, n, ma, ca)
        if proof.get("circuit_digest") != _ZB.circuit_digest(cid, n):
            return False
        last = chunks[-1]
        ln = int(last.get("num_steps") or 0)
        lnk = int(last.get("n_chips") or 0) or nk
        lma, lca = _ZB.cli_stats_chip(EXE, ln, lnk)
        if proof.get("vk_digest") != _ZB.vk_digest_chip(cid, n, lma, lca):
            return False
        for c in chunks:
            cn = int(c.get("num_steps") or 0)
            cnk = int(c.get("n_chips") or 0) or nk
            if cn <= 0 or not c.get("vk_digest"):
                return False
            if c.get("circuit_digest") != _ZB.circuit_digest(cid, cn):
                return False
            ma, ca = _ZB.cli_stats_chip(EXE, cn, cnk)
            if c.get("vk_digest") != _ZB.vk_digest_chip(cid, cn, ma, ca):
                return False
        return True
    except Exception:
        return False


def check(name, payload, proof):
    if not _digest_ok(proof):
        print(f"[{name}] ok=False (rejected by the local digest check)")
        return False
    td = tempfile.mkdtemp()
    pp, pf = os.path.join(td, "p.json"), os.path.join(td, "f.json")
    json.dump(payload, open(pp, "w")); json.dump(proof, open(pf, "w"))
    out = subprocess.run([EXE, "verify", "--proof", pf, "--payload", pp],
                         capture_output=True, text=True, timeout=1800)
    try:
        ok = json.loads(out.stdout.strip().splitlines()[-1]).get("ok")
        msg = json.loads(out.stdout.strip().splitlines()[-1]).get("msg", "")
    except Exception:
        ok, msg = None, (out.stdout + out.stderr)[-120:]
    print(f"[{name}] ok={ok} {str(msg)[:70]}")
    return ok is True


cases = []
g = json.loads(json.dumps(F)); g["chunks"] = [g["chunks"][1], g["chunks"][0]]
cases.append(("reordered", check("reordered", P, g)))
g = json.loads(json.dumps(F)); g["chunks"] = g["chunks"][1:]
cases.append(("dropped the first chunk", check("dropped the first chunk", P, g)))
g = json.loads(json.dumps(F))
g["chunks"][1]["z0"] = ["00" * 32] * len(g["chunks"][1]["z0"])
cases.append(("altered chunk z0", check("altered chunk z0", P, g)))
g2 = json.loads(json.dumps(P))
g2["zn"] = ["00" * 32] * len(g2["zn"])
cases.append(("altered block zn", check("altered block zn", g2, F)))
g = json.loads(json.dumps(F)); g["vk_digest"] = "00" * 32
cases.append(("altered top-level vk_digest", check("altered top-level vk_digest", P, g)))
g = json.loads(json.dumps(F)); g["chunks"][0]["vk_digest"] = "00" * 32
cases.append(("altered chunk vk_digest", check("altered chunk vk_digest", P, g)))
g = json.loads(json.dumps(F)); g["chunks"][0].pop("circuit_digest", None)
cases.append(("missing chunk circuit_digest", check("missing chunk circuit_digest", P, g)))

bad = [n for n, passed in cases if passed]
print("\nresult: ", "all rejected" if not bad else f"FAIL the following tampering was not rejected: {bad}")
sys.exit(1 if bad else 0)
