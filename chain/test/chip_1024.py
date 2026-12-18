import json, os, subprocess, sys, tempfile, time

_HERE = os.path.dirname(os.path.abspath(__file__))
_CHAIN = os.path.dirname(_HERE)
_DEMO = os.path.dirname(_CHAIN)
sys.path.insert(0, _CHAIN)
sys.path.insert(0, _HERE)
os.environ.setdefault("DEMO_CONFIG", os.path.join(_DEMO, "config.x1.json"))

from model import fq_str
from zkcore.hashing import blake3_compress, blake3_hash
from zkcore import step_xaddr as SXA
from zkcore.merkle import zero_subtree_root
from zkcore import zk_export as ZE

EXE = ZE._default_exe()
K = int(sys.argv[1]) if len(sys.argv) > 1 else 1024
NCH = int(sys.argv[2]) if len(sys.argv) > 2 else 1
CHUNK = sys.argv[3] if len(sys.argv) > 3 else "dynamic"
TXD = SXA.TXDEPTH
NULL = int(0)
ZR = [zero_subtree_root(d) for d in range(TXD + 1)]
CHAIN = fq_str("x1")

TXID = blake3_hash([int(CHAIN), int(0), int(0)] + [int(0)] * 17)

def h(n):
    return ZE._hex32(int(n))

levels = [dict() for _ in range(TXD + 1)]
def set_leaf(idx, val):
    levels[0][idx] = val
    i, d = idx, 0
    while d < TXD:
        sib = levels[d].get(i ^ 1, ZR[d])
        cur = levels[d][i]
        parent = blake3_compress(cur, sib) if i % 2 == 0 else blake3_compress(sib, cur)
        if len(levels) <= d + 1:
            levels.append(dict())
        levels[d + 1][i >> 1] = parent
        i >>= 1
        d += 1

def root():
    return levels[TXD].get(0, ZR[TXD])

def path(idx):
    sib, bits = [], []
    for d in range(TXD):
        i = idx >> d
        sib.append(levels[d].get(i ^ 1, ZR[d]))
        bits.append((idx >> d) & 1)
    return sib, bits

empty = SXA.empty_trees()
z0 = [empty[0]["root"], empty[1]["root"], empty[2]["root"],
      blake3_hash([int(0), int(0)]), int(3), SXA.tx_tree_root([]),
      int(0), int(0), int(0), int(CHAIN), int(0), int(0), int(0), int(0), int(0),
      int(0), int(0), int(0), empty[0]["root"]]

names = list(SXA.WIT_NAMES)
base = {n: int(0) for n in names}
base["txid_self"] = TXID
base["tx_chain"] = int(CHAIN)
base["bal_plain"] = int(0)
base["bal_salt"] = int(0)
base["block_ts"] = int(0)

steps, states = [], []
for i in range(K):
    sib, bits = path(i)
    v = dict(base)
    for d in range(TXD):
        v[f"tx_sib_{d}"] = sib[d]
        v[f"tx_bit_{d}"] = int(bits[d])
    set_leaf(i, TXID)
    steps.append({n: h(v.get(n, 0)) for n in names})
    st = list(z0)
    st[SXA.STATE_NAMES.index("txroot")] = root()
    st[SXA.STATE_NAMES.index("tx_count")] = int(i + 1)
    st[SXA.STATE_NAMES.index("block_hash")] = blake3_hash(
        [int(CHAIN), int(0), int(0), root(), int(0)])
    st[SXA.STATE_NAMES.index("prev_height")] = int(0)
    st[SXA.STATE_NAMES.index("prev_ts")] = int(0)
    states.append([h(x) for x in st])

zn = states[-1]
payload = {"circuit_id": "chip_1024", "n_steps": K, "params": ZE.params_dict(),
           "z0": [h(x) for x in z0], "zn": zn, "steps": steps,
           "states": ([] if os.environ.get("NOSTATES") else states),
           "hash": __import__("zkcore.hashing", fromlist=["HASH_TAG"]).HASH_TAG}
print(f"[build] {K} witness steps ready (txid={int(TXID) % 10**6}…)")

with tempfile.TemporaryDirectory() as td:
    pp = os.path.join(td, "p.json"); out = os.path.join(td, "proof.json")
    t0 = time.time(); json.dump(payload, open(pp, "w")); print(f"[build] payload {time.time()-t0:.1f}s / {os.path.getsize(pp)//1024} KB")
    t0 = time.time()
    r = subprocess.run([EXE, "prove", "--payload", pp, "--out", out, "--chip",
                        "--chips", str(NCH), "--chunk", CHUNK,
                        "--mem-mb", os.environ.get("ZK_MEM_MB", "6144")],
                       capture_output=True, text=True, timeout=7200)
    print(r.stderr.strip()[-700:])
    if not os.path.isfile(out):
        print("FAIL:", r.stdout[-500:]); sys.exit(1)
    pf = json.load(open(out))
    kb = len(pf["proof_b64"]) * 3 // 4 // 1024
    print(f"[prove] ok={pf['ok']} {time.time()-t0:.1f}s  proof={kb} KB")
    vp = os.path.join(td, "v.json")
    json.dump({"circuit_id": "chip_1024", "z0": payload["z0"], "zn": zn, "num_steps": K}, open(vp, "w"))
    t0 = time.time()
    r2 = subprocess.run([EXE, "verify", "--proof", out, "--payload", vp],
                        capture_output=True, text=True, timeout=3600)
    print(r2.stderr.strip()[-400:])
    print(f"[verify] {time.time()-t0:.1f}s -> {r2.stdout.strip()[:80]}")
    _keep = os.environ.get("KEEP_DIR")
    if _keep:
        os.makedirs(_keep, exist_ok=True)
        for _f in (pp, out, vp):
            dst = os.path.join(_keep, os.path.basename(_f))
            with open(_f, "rb") as _a, open(dst, "wb") as _b:
                _b.write(_a.read())
        print(f"[keep] artifacts saved to {_keep}")
