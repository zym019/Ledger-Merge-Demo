import hashlib
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FILES = ["config.y.json", "config.x1.json", "config.x2.json", "config.x3.json",
         "config.t1.json", "config.t2.json", "config.t3.json", "config.t4.json",
         "config.tee.json"]
BASE = os.path.join(ROOT, "data", "params.fp.json")

NODE_KEYS = ("id", "num", "host", "port", "data_root", "salt")
Y_KEYS = ("host", "port", "pubkey")
PARAM_KEYS = ("proof_mode", "block_interval_sec", "auth_expiry_height",
              "tee_backend", "tee_enabled", "zkp_backend", "xout_grind_max")


def _load(name):
    p = os.path.join(ROOT, name)
    if not os.path.exists(p):
        return None
    with open(p, encoding="utf-8") as f:
        return json.load(f)


def canon(d):
    if not isinstance(d, dict):
        return None
    node = d.get("node") or {}
    y = d.get("y") or {}
    tee = d.get("tee") or {}
    params = d.get("params") or {}
    th = params.get("threshold") or tee.get("threshold") or {}
    return {
        "chain_id": d.get("chain_id") or node.get("id"),
        "genesis_bal_commit": d.get("genesis_bal_commit"),
        "node": {k: node.get(k) for k in NODE_KEYS},
        "y": {k: y.get(k) for k in Y_KEYS},
        "tee": {
            "t": tee.get("t"), "members": tee.get("members"),
            "bls_pubkeys": tee.get("bls_pubkeys"), "endpoints": tee.get("endpoints"),
            "backend": tee.get("backend"),
        },
        "threshold": {k: th.get(k) for k in ("t", "n", "members")},
        "params": {k: params.get(k) for k in PARAM_KEYS},
    }


def fingerprint():
    per = {}
    for n in FILES:
        d = _load(n)
        if d is None:
            continue
        blob = json.dumps(canon(d), sort_keys=True, ensure_ascii=False,
                          separators=(",", ":")).encode()
        per[n] = hashlib.sha256(blob).hexdigest()
    glob = hashlib.sha256(
        json.dumps(per, sort_keys=True).encode()).hexdigest()
    return per, glob


def main(argv):
    per, glob = fingerprint()
    mode = argv[1] if len(argv) > 1 else ""
    for n, h in sorted(per.items()):
        print(f"  {n:20s} {h[:12]}")
    print(f"[params] global fingerprint {glob[:12]}... ({len(per)} configs)")

    if mode == "--write":
        os.makedirs(os.path.dirname(BASE), exist_ok=True)
        fd = os.open(BASE + ".tmp", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump({"global": glob, "files": per}, f, indent=2, sort_keys=True)
        os.replace(BASE + ".tmp", BASE)
        print(f"[params] baseline recorded -> {BASE}")
        return 0

    if mode == "--check":
        if not os.path.exists(BASE):
            print("[params] no baseline recorded (first run) => writing the current values")
            return main([argv[0], "--write"])
        with open(BASE, encoding="utf-8") as f:
            old = json.load(f)
        if old.get("global") == glob:
            print("[params] parameter fingerprint matches the baseline")
            return 0
        of = old.get("files") or {}
        diff = [n for n in per if of.get(n) and of[n] != per[n]]
        newf = [n for n in per if n not in of]
        print("[params] ✗ parameters differ from the baseline:")
        if diff:
            print("      changed: " + ", ".join(diff))
        if newf:
            print("      added:   " + ", ".join(newf))
        print("      - if the config change was intended => python3 chain/params_fp.py --write to update the baseline")
        print("      - otherwise the deployment was modified (wipe data/, rerun init_anchors.py and realign)")
        return 9
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
