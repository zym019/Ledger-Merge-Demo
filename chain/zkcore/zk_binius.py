
import hashlib
import json
import os
import subprocess
import tempfile

from . import step_xaddr as SX
from .hashing import HASH_TAG as _HASH_WANT, HASH_BITS as _HASH_BITS, HASH_BYTES as _HASH_BYTES

_FEATURE_FLAG = " (set config.zkp.json.hash and POC_HASH to the same value, then `bash run.sh reset`)"

TAG = "pocdemo/zk_binius/v2-zk"

_HASH_CACHE = {}
_HASH_WARNED = set()


def hash_variant(exe: str) -> str:
    st = os.stat(exe)
    key = (os.path.abspath(exe), st.st_mtime_ns, st.st_size)
    if key in _HASH_CACHE:
        return _HASH_CACHE[key]
    r = subprocess.run([exe, "hash"], capture_output=True, text=True, timeout=120)
    if r.returncode != 0:
        raise RuntimeError(
            "[hash=%s] the proving backend does not support the `hash` subcommand (old binary?): %s\n"
            "  stderr=%s\n  -> rebuild: cargo build --release%s"
            % (_HASH_WANT, exe, r.stderr[-300:], _FEATURE_FLAG))
    rep = json.loads(r.stdout or "{}") or {}
    v = str(rep.get("hash_variant") or "").strip()
    if not v:
        raise RuntimeError("[hash=%s] the proving backend did not report a hash variant: %s -> %s"
                           % (_HASH_WANT, exe, r.stdout[:200]))
    wb = str(rep.get("width_bits") or "")
    if wb and wb != str(_HASH_BITS):
        raise RuntimeError("[hash=%s] circuit width mismatch: binary=%s bit, off-chain=%s bit "
                           "(wrong prebuilt binary in zkp/bin/ => run.sh deploys by config hash)"
                           % (_HASH_WANT, wb, _HASH_BITS))
    _HASH_CACHE[key] = v
    return v


def require_hash_match(exe: str = None, strict: bool = True):
    if exe is None:
        try:
            from . import zk_export as _ZE
            exe = _ZE._default_exe()
        except Exception:
            return
    if not exe or not os.path.isfile(exe):
        return
    got = hash_variant(exe)
    if got == _HASH_WANT:
        return
    msg = ("[hash=%s] hash variant mismatch: off-chain POC_HASH=%s, binary self-reports %s (%s).\n"
           "  -> set config.zkp.json.hash and POC_HASH to the same value, then: "
           "bash run.sh reset && bash run.sh start zk"
           % (_HASH_WANT, _HASH_WANT, got, exe))
    if strict:
        raise RuntimeError(msg)
    if got not in _HASH_WARNED:
        _HASH_WARNED.add(got)
        print("[zk_binius] ⚠ " + msg, flush=True)



def depths_csv() -> str:
    return f"{SX.KDEPTH},{SX.DEPTH},{SX.TXDEPTH},{SX.YDEPTH},{SX.TREE_Y_DEPTH}"


def _model():
    try:
        import model as _m
        return _m
    except ImportError:
        from .. import model as _m
        return _m


def chains_csv() -> str:
    return ",".join(_model().SRC_CHAINS)


def params_dict() -> dict:
    _m = _model()
    return {
        "kdepth": SX.KDEPTH,
        "depth": SX.DEPTH,
        "txdepth": SX.TXDEPTH,
        "ydepth": SX.YDEPTH,
        "tree_y": SX.TREE_Y_DEPTH,
        "n_src": len(_m.SRC_CHAINS),
    }


def params_fingerprint() -> str:
    _m = _model()
    return (f"k{SX.KDEPTH}_d{SX.DEPTH}_t{SX.TXDEPTH}_y{SX.YDEPTH}"
            f"_ty{SX.TREE_Y_DEPTH}_n{len(_m.SRC_CHAINS)}")


def exe_params() -> list:
    return ["--depths", depths_csv(), "--chains", chains_csv()]


def circuit_digest(circuit_id: str, n_steps: int) -> str:
    s = f"{TAG}|cd|{circuit_id}|{params_fingerprint()}|{int(n_steps)}"
    return hashlib.sha256(s.encode()).hexdigest()


def shape_digest() -> str:
    names = ",".join(SX.STATE_NAMES)
    s = (f"{TAG}|shape|{SX.Z_LEN}|{names}|{params_fingerprint()}|{_HASH_WANT}")
    return hashlib.sha256(s.encode()).hexdigest()


def vk_digest_chip(circuit_id: str, n_steps: int,
                   main_and: int, chip_and: int) -> str:
    s = (f"{TAG}|vk|chip|{circuit_id}|{params_fingerprint()}|{int(n_steps)}"
         f"|main={int(main_and)},chip={int(chip_and)}")
    return hashlib.sha256(s.encode()).hexdigest()


_STATS_CHIP_CACHE = {}


def cli_stats_chip(exe: str, n_steps: int, n_chips: int = 1):
    n_steps, n_chips = int(n_steps), int(n_chips) or 1
    key = (exe, n_steps, n_chips, tuple(exe_params()))
    if key in _STATS_CHIP_CACHE:
        return _STATS_CHIP_CACHE[key]
    cmd = [exe, "stats-chip", "--steps", str(n_steps),
           "--chips", str(n_chips)] + list(exe_params())
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
    if r.returncode != 0:
        raise RuntimeError(f"stats-chip failed rc={r.returncode}: "
                           f"{(r.stdout + r.stderr)[-300:]}")
    try:
        out = json.loads(r.stdout.strip())
    except Exception as e:
        raise RuntimeError(f"stats-chip output is not JSON: {e}: {r.stdout[:200]}")
    val = (int(out["n_and_main"]), int(out["n_and_chip"]))
    _STATS_CHIP_CACHE[key] = val
    return val


def _hex32(v) -> str:
    n = int(v)
    if n < 0 or n >= (1 << _HASH_BITS):
        raise ValueError(f"value exceeds {_HASH_BITS} bits: {n}")
    return n.to_bytes(_HASH_BYTES, "little").hex()


def export_block(vals_list, z0, zn_hex, circuit_id="x_step", chain_step=SX,
                 params=None, seed_vals=None, states=None) -> dict:
    state_n = len(chain_step.STATE_NAMES)
    if len(z0) != state_n:
        raise ValueError(f"z0 length {len(z0)} != {state_n}")
    if len(zn_hex) != state_n:
        raise ValueError(f"zn length {len(zn_hex)} != {state_n}")

    steps = []
    for vals in vals_list:
        one = {}
        for nm in chain_step.WIT_NAMES:
            v = vals.get(nm)
            one[nm] = _hex32(0 if v is None else int(v))
        if seed_vals:
            for nm, v in seed_vals.items():
                one.setdefault(nm, _hex32(v))
        steps.append(one)

    out = {
        "circuit_id": circuit_id,
        "num_steps": len(steps),
        "params": params if params is not None else params_dict(),
        "z0": [_hex32(int(z0[k])) for k in range(state_n)],
        "zn": list(zn_hex),
        "steps": steps,
        "hash": _HASH_WANT,
    }
    if states:
        if len(states) != len(steps):
            raise ValueError(f"states count {len(states)} != step count {len(steps)}")
        out["states"] = [[_hex32(int(x)) for x in st] for st in states]
    return out


def cli_prove(exe, payload: dict, timeout=3600, publish: bool = True) -> dict:
    require_hash_match(exe)
    with tempfile.TemporaryDirectory() as td:
        pp = os.path.join(td, "payload.json")
        out = os.path.join(td, "proof.json")
        with open(pp, "w", encoding="utf-8") as f:
            json.dump(payload, f)
        cmd = [exe, "prove", "--payload", pp, "--out", out, "--chip"] + exe_params()
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        if os.path.isfile(out):
            try:
                with open(out, encoding="utf-8") as f:
                    art = json.load(f)
                if art.get("ok"):
                    return art
            except Exception:
                pass
        if not r.stdout.strip():
            return {"ok": False,
                    "msg": f"no stdout (rc={r.returncode}) stderr={r.stderr[-800:]}"}
        try:
            return json.loads(r.stdout)
        except json.JSONDecodeError as e:
            return {"ok": False, "msg": f"stdout is not JSON: {e}; {r.stdout[:300]}"}


def cli_verify(exe, proof_b64, _vk_b64, z0_hex, num_steps, matrix=None, vk_path=None,
               circuit_id="", circuit_digest="", vk_digest="", zn=None,
               chunks=None, mode="", n_chips=0, timeout=3600) -> dict:
    require_hash_match(exe)
    if not zn:
        return {"ok": False,
                "msg": "verify requires zn (the binius backend's public IO = z0 || zn)"}
    chunks = list(chunks or [])
    if not proof_b64 and not chunks:
        return {"ok": False, "msg": "verify requires proof_b64 or chunks"}
    with tempfile.TemporaryDirectory() as td:
        pfp = os.path.join(td, "proof.json")
        pp = os.path.join(td, "payload.json")
        with open(pfp, "w", encoding="utf-8") as f:
            json.dump({"ok": True, "backend": "binius64-sha256",
                       "circuit_id": circuit_id, "circuit_digest": circuit_digest,
                       "vk_digest": vk_digest, "num_steps": num_steps,
                       "proof_b64": proof_b64, "zn": list(zn),
                       "mode": mode, "n_chips": int(n_chips or 0),
                       "chunks": chunks}, f)
        with open(pp, "w", encoding="utf-8") as f:
            json.dump({"circuit_id": circuit_id, "z0": list(z0_hex),
                       "zn": list(zn), "num_steps": num_steps}, f)
        cmd = [exe, "verify", "--proof", pfp, "--payload", pp] + exe_params()
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        if not r.stdout.strip():
            return {"ok": False,
                    "msg": f"no stdout (rc={r.returncode}) stderr={r.stderr[-800:]}"}
        try:
            return json.loads(r.stdout)
        except json.JSONDecodeError as e:
            return {"ok": False, "msg": f"stdout is not JSON: {e}; {r.stdout[:300]}"}
