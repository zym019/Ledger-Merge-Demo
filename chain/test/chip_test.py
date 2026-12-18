import json, os, subprocess, sys, tempfile

_HERE = os.path.dirname(os.path.abspath(__file__))
_CHAIN = os.path.dirname(_HERE)
_DEMO = os.path.dirname(_CHAIN)
sys.path.insert(0, _CHAIN)
sys.path.insert(0, _HERE)
os.environ.setdefault("DEMO_CONFIG", os.path.join(_DEMO, "config.x1.json"))

import e2e_xaddr as E2E
import e2e_binius as EB
from zkcore import zk_export as ZE

EXE = ZE._default_exe()
K = int(sys.argv[1]) if len(sys.argv) > 1 else 3

z0, vals_all, steps_in, trees_all = E2E.build_block()
vals = vals_all[:K]
trees_final = steps_in[K] if K < len(steps_in) else trees_all

def state_after(k):
    if k == 0:
        return list(z0)
    tr = steps_in[k] if k < len(steps_in) else trees_all
    s, _bal = EB.final_state(z0, vals[:k], tr)
    return s

states = [state_after(k) for k in range(1, K + 1)]
zn = [ZE._hex32(int(x)) for x in states[-1]]

payload = ZE.export_block(vals_all[:K], z0, zn, circuit_id="chip_test")
payload["states"] = [[ZE._hex32(int(x)) for x in st] for st in states]

with tempfile.TemporaryDirectory() as td:
    pp = os.path.join(td, "p.json"); out = os.path.join(td, "proof.json")
    json.dump(payload, open(pp, "w"))
    r = subprocess.run([EXE, "prove", "--payload", pp, "--out", out, "--chip"],
                       capture_output=True, text=True, timeout=1800)
    print(r.stderr[-1200:])
    if not os.path.isfile(out):
        print("STDOUT:", r.stdout[-800:]); sys.exit(1)
    pf = json.load(open(out))
    print("[prove]", pf["ok"], pf["msg"], "mode=", pf["mode"], "proof_KB=", len(pf["proof_b64"])*3//4//1024)
    vp = os.path.join(td, "v.json")
    json.dump({"circuit_id": "chip_test", "z0": payload["z0"], "zn": zn, "num_steps": K}, open(vp, "w"))
    r2 = subprocess.run([EXE, "verify", "--proof", out, "--payload", vp],
                        capture_output=True, text=True, timeout=1800)
    print(r2.stderr[-600:])
    print("[verify]", r2.stdout.strip()[:200])
