import os

def _demo_root() -> str:
    here = os.path.dirname(os.path.abspath(__file__))
    return os.path.normpath(os.path.join(here, "..", ".."))

def resolve(path: str) -> str:
    path = os.path.expanduser(str(path))
    return os.path.normpath(path if os.path.isabs(path)
                            else os.path.join(_demo_root(), path))

def _cfg_value(key: str) -> str:
    try:
        import config as C
        return str((C.zkp_cfg() or {}).get(key) or "")
    except Exception:
        return ""

def hash_bin_name() -> str:
    hv = (os.environ.get("POC_HASH") or _cfg_value("hash") or "blake3").strip().lower()
    return {
        "blake3": "zk_binius.blake3", "sha256": "zk_binius.sha256",
        "sha3": "zk_binius.sha3", "sha3-384": "zk_binius.sha3-384",
        "sha3-512": "zk_binius.sha3-512",
    }.get(hv, "zk_binius.blake3")

def hash_bin_path() -> str:
    return os.path.join(_demo_root(), "zkp", "bin", hash_bin_name())

def configured_exe() -> str:
    d = _cfg_value("bin") or _cfg_value("exe")
    p = resolve(d) if d else ""
    if p and os.path.isfile(p) and "target" + os.sep not in p:
        return p
    return hash_bin_path()

def _default_exe() -> str:
    for cand in (os.environ.get("ZK_EXE"), configured_exe()):
        if cand:
            r = resolve(cand)
            if os.path.isfile(r):
                return r
    cand = hash_bin_path()
    if os.path.isfile(cand):
        return cand
    return ""

def require_exe(exe: str = "") -> str:
    p = resolve(exe) if exe else ""
    if not (p and os.path.isfile(p)):
        p = _default_exe()
    if p and os.path.isfile(p):
        if not os.access(p, os.X_OK):
            raise RuntimeError(
                f"zk_binius is not executable: {p}\n  -> fix: chmod +x {p}")
        return p
    default = hash_bin_path()
    raise RuntimeError(
        "cannot find the zk proving backend executable:\n"
        f"  config.zkp.json -> exe = {configured_exe() or '(not configured)'}\n"
        f"  default expected path = {default}\n"
        "  -> build: cd zkp && ./build.sh; "
        "or set ZK_EXE to a path (relative paths resolve from the demo root)")

from .zk_binius import (
    export_block,
    cli_prove,
    cli_verify,
    circuit_digest,
    params_dict,
    _hex32,
)
