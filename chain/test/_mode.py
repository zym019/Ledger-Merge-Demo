
import os

_ALIAS = {"zkp": "zk", "tee-only": "tee", "tee_only": "tee", "": None}


def _read(path):
    try:
        with open(path, encoding="utf-8") as f:
            return (f.read() or "").strip().lower() or None
    except OSError:
        return None


def features(demo=None):
    root = demo or os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
    mode = _read(os.path.join(root, "data", ".proof_mode"))
    if mode is None:
        mode = _read(os.path.join(root, "data", ".mode"))
    if mode is None:
        mode = (os.environ.get("DEMO_PROOF_MODE") or "").strip().lower() or "both"
    mode = _ALIAS.get(mode, mode) or "both"
    if mode not in ("both", "zk", "tee"):
        mode = "both"
    return {"mode": mode, "zk": mode in ("both", "zk"), "tee": mode in ("both", "tee")}


def skip(msg):
    print(f"  [SKIP] {msg}", flush=True)
    return True
