import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
os.chdir(os.path.dirname(os.path.abspath(__file__)))

try:
    from zkcore import zkp
except Exception as e:
    print(json.dumps({"ok": False, "error": f"failed to import zkp: {e}"}))
    raise SystemExit(0)

try:
    d = json.load(sys.stdin)
    ok = bool(zkp.verify(d.get("proof"), d.get("header")))
    print(json.dumps({"ok": ok}))
except Exception as e:
    print(json.dumps({"ok": False, "error": f"{type(e).__name__}: {e}"}))
