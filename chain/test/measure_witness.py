import json, os, sys, tempfile, time

HERE = os.path.dirname(os.path.abspath(__file__))
CHAIN = os.path.dirname(HERE)
DEMO = os.path.dirname(CHAIN)
sys.path.insert(0, CHAIN)
sys.path.insert(0, HERE)
os.environ.setdefault("DEMO_CONFIG", os.path.join(DEMO, "config.x1.json"))

import e2e_xaddr as E2E
import e2e_binius as EB
from zkcore import zk_export as ZE

K = int(sys.argv[1]) if len(sys.argv) > 1 else 3

t0 = time.time()
z0, vals_all, steps_in, trees_all = E2E.build_block()
t1 = time.time()

def state_after(k):
    if k == 0:
        return list(z0)
    tr = steps_in[k] if k < len(steps_in) else trees_all
    s, _bal = EB.final_state(z0, vals_all[:k], tr)
    return s

states = [state_after(k) for k in range(1, K + 1)]
zn = [ZE._hex32(int(x)) for x in states[-1]]
t2 = time.time()

payload = ZE.export_block(vals_all[:K], z0, zn, circuit_id="witness_bench")
payload["states"] = [[ZE._hex32(int(x)) for x in st] for st in states]
t3 = time.time()

td = tempfile.mkdtemp(prefix="wb_")
pp = os.path.join(td, "p.json")
json.dump(payload, open(pp, "w"))
t4 = time.time()

print(f"steps={K}")
print(f"  build_block (transactions + trees) : {t1-t0:6.2f} s")
print(f"  per-step states + zn               : {t2-t1:6.2f} s")
print(f"  export_block (19 elements x steps) : {t3-t2:6.2f} s")
print(f"  json.dump                          : {t4-t3:6.2f} s")
print(f"  PYTHON WITNESS TOTAL               : {t4-t0:6.2f} s   (payload {os.path.getsize(pp)/1024:.0f} KB)")
