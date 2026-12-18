
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
DEMO_ROOT = os.path.abspath(os.path.join(HERE, ".."))

member = sys.argv[1] if len(sys.argv) > 1 else None
if member not in ("t1", "t2", "t3", "t4"):
    print("usage: python3 run.py <t1|t2|t3|t4>")
    sys.exit(1)
os.environ.setdefault("DEMO_CONFIG",
                      os.path.join(DEMO_ROOT, f"config.{member}.json"))
os.environ["DEMO_TEE_MEMBER"] = member

import tee_server
sys.exit(tee_server.main())
