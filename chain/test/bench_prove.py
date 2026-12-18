import os
import sys
import time

os.environ["FULL"] = "1"

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.dirname(HERE))

import test_cum_tree as TC

xb = TC.fresh_chain("BENCH")

TC.mint(xb, TC.NAMES[0], 200000)
blk0 = xb.pack_block(submit_to_y=False)
t0 = time.perf_counter()
TC.prove_only(xb, blk0)
d0 = time.perf_counter() - t0

TC.spend(xb, TC.NAMES[0], [(b"bench-other", 1000, xb.chain_id)], "bench")
blk1 = xb.pack_block(submit_to_y=False)
t1 = time.perf_counter()
TC.prove_only(xb, blk1)
d1 = time.perf_counter() - t1

print(f"[bench] mint block  {d0:5.2f}s  proof≈{len(str(blk0.proof)) / 1024:.0f}KB")
print(f"[bench] transfer block  {d1:5.2f}s  proof≈{len(str(blk1.proof)) / 1024:.0f}KB")
