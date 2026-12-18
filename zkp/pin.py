#!/usr/bin/env python3
import hashlib
import json
import os
import subprocess
import sys
for _s in (sys.stdout, sys.stderr):
    try:
        _s.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)

def _hash_variant() -> str:
    env = (os.environ.get("ZK_HASH_VARIANT") or os.environ.get("POC_HASH") or "").strip().lower()
    if env:
        return env
    try:
        import json
        with open(os.path.join(ROOT, "config.zkp.json"), encoding="utf-8") as f:
            return str((json.load(f) or {}).get("hash") or "blake3").strip().lower()
    except Exception:
        return "blake3"

_BIN_NAME = {
    "blake3": "zk_binius.blake3", "sha256": "zk_binius.sha256",
    "sha3": "zk_binius.sha3", "sha3-384": "zk_binius.sha3-384",
    "sha3-512": "zk_binius.sha3-512",
}.get(_hash_variant(), "zk_binius.blake3")
BIN = os.path.join(HERE, "bin", _BIN_NAME)
PIN = os.path.join(HERE, "bin", _BIN_NAME + ".pin")


def _sha256_file(p: str) -> str:
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def src_digest() -> tuple:
    files = []
    for name in sorted(os.listdir(os.path.join(HERE, "src"))):
        if name.endswith(".rs"):
            files.append(("src/" + name, os.path.join(HERE, "src", name)))
    cargo = os.path.join(HERE, "Cargo.toml")
    if os.path.isfile(cargo):
        files.append(("Cargo.toml", cargo))
    h = hashlib.sha256()
    for label, path in files:
        h.update(label.encode())
        h.update(b"\0")
        with open(path, "rb") as f:
            data = f.read()
        h.update(data.replace(b"\r\n", b"\n"))
    return h.hexdigest(), [label for label, _ in files]


def _deps_digest() -> str:
    try:
        import re
        txt = open(os.path.join(HERE, "Cargo.toml"), encoding="utf-8").read()
        m = re.search(r'path\s*=\s*"([^"]*binius64[^"]*)"', txt)
        if not m:
            return ""
        base = os.path.normpath(os.path.join(HERE, m.group(1)))
        for _ in range(3):
            if os.path.isdir(os.path.join(base, "crates")):
                break
            base = os.path.dirname(base)
        if not os.path.isdir(os.path.join(base, "crates")):
            return ""
        h = hashlib.sha256()
        n = 0
        for dirpath, dirnames, filenames in os.walk(os.path.join(base, "crates")):
            dirnames[:] = sorted(d for d in dirnames
                                 if d not in ("target", "__pycache__", ".git"))
            for fn in sorted(filenames):
                if not fn.endswith((".rs", ".toml")):
                    continue
                p = os.path.join(dirpath, fn)
                h.update(os.path.relpath(p, base).replace(os.sep, "/").encode())
                h.update(b"\0")
                with open(p, "rb") as f:
                    h.update(f.read())
                n += 1
        return h.hexdigest() if n else ""
    except Exception:
        return ""


def _rustc() -> str:
    try:
        r = subprocess.run(["rustc", "--version"], capture_output=True, text=True,
                           timeout=20)
        return (r.stdout or "").strip()
    except Exception:
        return ""


def snapshot() -> dict:
    if not os.path.isfile(BIN):
        raise SystemExit(f"pin: binary not found: {os.path.relpath(BIN, ROOT)}"
                         f"(run bash zkp/build.sh first)")
    sd, names = src_digest()
    return {
        "binary": os.path.relpath(BIN, ROOT).replace(os.sep, "/"),
        "sha256": _sha256_file(BIN),
        "size": os.path.getsize(BIN),
        "src_digest": sd,
        "src_files": names,
        "deps_digest": _deps_digest(),
        "rustc": _rustc(),
        "rustflags": os.environ.get("RUSTFLAGS", ""),
        "built_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
    }


def cmd_write() -> int:
    cur = snapshot()
    cur["comment"] = ("zk_binius recorded fingerprint -- written automatically by `bash zkp/build.sh`; "
                      "after changing zkp/src you must rebuild and re-pin, otherwise check.py C10 refuses to start.")
    with open(PIN, "w", encoding="utf-8", newline="\n") as f:
        json.dump(cur, f, ensure_ascii=False, indent=2, sort_keys=False)
        f.write("\n")
    print(f"pin: wrote {os.path.relpath(PIN, ROOT)}")
    print(f"     sha256={cur['sha256']}")
    print(f"     src_digest={cur['src_digest']}  ({len(cur['src_files'])} files)")
    return 0


def cmd_show() -> int:
    print(json.dumps(snapshot(), ensure_ascii=False, indent=2))
    return 0


def cmd_verify() -> int:
    out = {"ok": False, "checks": [], "diffs": []}
    if not os.path.isfile(PIN):
        out["reason"] = (f"the recorded fingerprint {os.path.relpath(PIN, ROOT)} is missing => cannot tell whether this binary was "
                         "built from the current sources (run bash zkp/build.sh to rebuild and pin)")
        print(json.dumps(out, ensure_ascii=False))
        return 1
    try:
        with open(PIN, encoding="utf-8") as f:
            pin = json.load(f)
    except Exception as e:
        out["reason"] = f"the recorded fingerprint is unparsable: {e}"
        print(json.dumps(out, ensure_ascii=False))
        return 1
    if not os.path.isfile(BIN):
        out["reason"] = ("binary not found: " + str(pin.get("binary") or os.path.relpath(BIN, ROOT))
                         + "(deleted, or not built after moving machines)")
        print(json.dumps(out, ensure_ascii=False))
        return 1

    cur = snapshot()
    if cur["sha256"] != pin.get("sha256"):
        out["diffs"].append({
            "what": "binary_sha256",
            "pinned": str(pin.get("sha256"))[:16] + "…",
            "actual": cur["sha256"][:16] + "…",
            "why": "the zk_binius on disk does not match the recorded fingerprint (replaced / rebuilt without re-pinning)",
        })
    else:
        out["checks"].append("binary_sha256")
    if cur["src_digest"] != pin.get("src_digest"):
        changed = []
        if sorted(cur["src_files"]) != sorted(pin.get("src_files") or []):
            changed.append("file set changed")
        out["diffs"].append({
            "what": "src_digest",
            "pinned": str(pin.get("src_digest"))[:16] + "…",
            "actual": cur["src_digest"][:16] + "…",
            "why": "zkp/src or Cargo.toml changed but the binary is still the old one" +
                   (f"({', '.join(changed)})" if changed else "") +
                   " => the audited sources != the deployed code",
        })
    else:
        out["checks"].append("src_digest")

    out["ok"] = not out["diffs"]
    if out["ok"]:
        out["reason"] = (f"the binary matches the recorded fingerprint (sha256={cur['sha256'][:16]}..., "
                         f"src={cur['src_digest'][:12]}…,{cur['size']} B)")
    else:
        out["reason"] = ("fingerprint check failed => run bash zkp/build.sh to rebuild (it re-pins automatically); "
                         "if the replacement was intentional (e.g. rebuilt on another machine), pin it and rerun the self-check")
    print(json.dumps(out, ensure_ascii=False))
    return 0 if out["ok"] else 1


def main() -> int:
    cmd = (sys.argv[1] if len(sys.argv) > 1 else "verify").strip().lower()
    if cmd == "write":
        return cmd_write()
    if cmd == "show":
        return cmd_show()
    if cmd == "verify":
        return cmd_verify()
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main())
