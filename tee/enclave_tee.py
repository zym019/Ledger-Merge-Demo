#!/usr/bin/env python3

import base64
import json
import os
import sys

_HERE = os.path.dirname(os.path.abspath(__file__))
for _p in (os.environ.get("PYTHONPATH", ""),
           os.path.abspath(os.path.join(_HERE, "..", "chain"))):
    if _p and _p not in sys.path:
        sys.path.insert(0, _p)

import bls_multisig
try:
    from config import derive_y_privkey
except ImportError:
    derive_y_privkey = None
from enclave_core import (SgxEnclave, ChunkAssembler, enclave_config,
                          mrenclave, seal_share, unseal_share)
from model import serve
from secp256k1 import privkey_to_pubkey

DEFAULT_PORTS = {"t1": 9401, "t2": 9402, "t3": 9403, "t4": 9404}


def _load_cfg() -> dict:
    member = os.environ.get("DEMO_TEE_MEMBER", "t1")
    demo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    path = os.environ.get("DEMO_CONFIG", os.path.join(demo_root, f"config.{member}.json"))
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def _y_pubkey_of(cfg: dict):
    ycfg = (cfg.get("nodes", {}) or {}).get("y") or cfg.get("y") or {}
    if ycfg.get("pubkey"):
        return bytes.fromhex(str(ycfg["pubkey"]))
    if derive_y_privkey is not None:
        try:
            return privkey_to_pubkey(derive_y_privkey(cfg["params"]))
        except Exception:
            pass
    return None


def _measurement(member: str, t: int, members: list, y_pub) -> bytes:
    return mrenclave(enclave_config(member, t, members, y_pub))


def _genkey(member: str, t: int, members: list, y_pub) -> int:
    sk, pk = bls_multisig.keygen()
    enc = SgxEnclave(member, sk.hex(), t, members, y_pubkey=y_pub)
    print(f"PUBKEY:{member}:{pk.hex()}", flush=True)
    print(f"SEALED:{enc.sealed_blob().hex()}", flush=True)
    del sk
    return 0


def _unsealed_pubkey(enc: "SgxEnclave") -> str:
    sk = bytes.fromhex(unseal_share(enc.sealed_blob(), enc.measurement))
    return bls_multisig.pk_from_sk(sk).hex()


def main():
    try:
        import resource
        _soft, _hard = resource.getrlimit(resource.RLIMIT_DATA)
        if _hard == resource.RLIM_INFINITY and _soft != resource.RLIM_INFINITY:
            resource.setrlimit(resource.RLIMIT_DATA,
                               (resource.RLIM_INFINITY, resource.RLIM_INFINITY))
            print(f"[enclave] RLIMIT_DATA raised from {_soft} to unlimited", flush=True)
    except Exception as _e:
        print(f"[enclave] raising RLIMIT_DATA failed (ignored): {_e}", flush=True)

    member = os.environ.get("DEMO_TEE_MEMBER")
    if not member and len(sys.argv) > 1:
        member = sys.argv[1]
    if member not in DEFAULT_PORTS:
        raise SystemExit("the enclave needs DEMO_TEE_MEMBER=t1|t2|t3|t4 (injected via manifest loader.env)")
    if "--genkey" in sys.argv:
        _cfg = _load_cfg()
        _th = _cfg["params"]["threshold"]
        _members, _t = list(_th["members"]), int(_th["t"])
        _yp = _y_pubkey_of(_cfg)
        if not _yp:
            raise SystemExit(
                f"enclave[{member}] cannot determine the y authorization public key (config is missing y.pubkey, "
                f"and it cannot be derived from params) => the measurement cannot bind y, refusing keygen")
        return _genkey(member, _t, _members, _yp)
    cfg = _load_cfg()
    _node = ((cfg.get("nodes", {}) or {}).get(member)
             or cfg.get("node") or {})
    port = int(_node.get("tee_port", DEFAULT_PORTS[member]))
    th = cfg["params"]["threshold"]
    members, t = list(th["members"]), int(th["t"])
    ycfg = cfg.get("nodes", {}).get("y") or cfg.get("y")
    if not ycfg:
        raise SystemExit("config is missing the nodes.y section (standalone node config structure)")
    if member not in members:
        raise SystemExit(f"unknown TEE member {member} (configured members {members})")
    registry = {str(k): str(v).lower()
                for k, v in (ycfg.get("tee_bls_pubkeys") or {}).items()}
    if not registry:
        raise SystemExit(
            "config y.tee_bls_pubkeys is empty (the member public-key registry): run python3 tee/keygen.py first")
    if member not in registry:
        raise SystemExit(
            f"this member {member} is not in the registry (registered {sorted(registry)}) => rerun keygen first")
    expected_pk = registry[member]

    import model as _model
    _dep = cfg["params"].get("depths") or {}
    if _dep and hasattr(_model, "D_UTXO"):
        _model.D_UTXO = int(_dep.get("d_utxo", _model.D_UTXO))
        _model.D_TXREF = int(_dep.get("d_txref", _model.D_TXREF))
        print(f"[enclave:{member}] depth alignment: D_UTXO={_model.D_UTXO} D_TXREF={_model.D_TXREF}",
              flush=True)
    y_pub = _y_pubkey_of(cfg)
    if not y_pub:
        raise SystemExit(
            f"enclave[{member}] cannot determine the y authorization public key (config is missing y.pubkey)"
            f" => the measurement does not match, refusing to start")

    sealed_hex = next((a for a in sys.argv[1:]
                       if len(a) >= 16 and all(c in "0123456789abcdef" for c in a.lower())),
                      None)
    if not sealed_hex:
        raise SystemExit(
            f"enclave[{member}] the sealed private-key blob is missing => run keygen first: python3 tee/keygen.py"
            f"(all members at once; run.sh start does not run keygen automatically)")
    enc = SgxEnclave.from_sealed(member, bytes.fromhex(sealed_hex),
                                 t, members,
                                 y_chain_id=ycfg.get("id", "y"),
                                 y_pubkey=y_pub,
                                 log=lambda *a: print(*a, flush=True),
                                 paged=(os.environ.get("POC_PAGED_STATE") == "1"))
    try:
        _pk = _unsealed_pubkey(enc)
    except Exception as e:
        raise SystemExit(f"enclave[{member}] unsealing the private key failed: {e}")
    if _pk != expected_pk:
        raise SystemExit(
            f"enclave[{member}] private-key self-check failed: unsealed public key {_pk[:16]}... != registry "
            f"{expected_pk[:16]}... (the blob and the registry are not the same key set / the enclave was replaced)"
            f"=> rerun keygen and clear data/")
    src = "sealed-from-host"

    def do_health(self):
        return {"ok": True, "member": member,
                "runtime": os.environ.get("TEE_RUNTIME") or "gramine-direct",
                "identifier": enc.identifier, "measurement": enc.measurement.hex(),
                "share_source": src, "pubkey": expected_pk,
                "t": t, "n": len(members), "members": members,
                "y_pubkey": (y_pub.hex() if isinstance(y_pub, (bytes, bytearray))
                             else str(y_pub or ""))}

    def do_verified(self):
        from urllib.parse import parse_qs, urlparse
        q = parse_qs(urlparse(getattr(self, "path", "") or "").query)
        ch = (q.get("chain") or q.get("chain_id") or [""])[0]
        return {"ok": True, "member": member, "chain": ch,
                "x_hash": enc.verified_hash(ch),
                "verified_hash": enc.verified_hash(ch),
                "x_height": enc.x_height(ch),
                "verified_count": enc.verified_count(ch),
                "y_height": enc.ychain_height(),
                "ychain_height": enc.ychain_height(),
                "y_hash": enc.y_hash(),
                "state_commit": enc.state_commit(ch),
                "state_digest": enc.state_digest(ch),
                "paged": bool(getattr(enc, "paged", False)),
                "state_root": enc.state_root(ch),
                "sd_scheme": enc.sd_scheme()}

    def do_state_snapshot(self):
        from urllib.parse import parse_qs, urlparse
        q = parse_qs(urlparse(getattr(self, "path", "") or "").query)
        ch = (q.get("chain") or q.get("chain_id") or [""])[0]
        if not ch:
            return {"ok": False, "error": "missing the chain parameter"}
        if enc.verified_hash(ch) is None:
            return {"ok": False, "error": f"{ch} has no verified block yet, nothing to export"}
        blob = enc.export_snapshot(ch)
        return {"ok": True, "member": member, "chain": ch,
                "cursor": enc.verified_hash(ch),
                "snapshot": base64.b64encode(blob).decode()}

    _asm = ChunkAssembler(int(os.environ.get("POC_TEE_LOAD_MAX_BYTES")
                              or 256 * 1024 * 1024))

    def do_load_state(self, body):
        _b = body or {}
        ch = str(_b.get("chain") or "")
        if not ch:
            return {"ok": False, "error": "missing the chain parameter"}
        if _b.get("snapshot_reset"):
            _asm.reset(ch)
        snap_b64 = _b.get("snapshot")
        snap = base64.b64decode(snap_b64) if snap_b64 else None
        _chunk = _b.get("snapshot_chunk")
        if _chunk is not None:
            _st, _n, _msg = _asm.push(ch, _b.get("snapshot_offset", 0), _chunk,
                                      _b.get("snapshot_total", 0))
            if _st == "error":
                return {"ok": False, "member": member, "chain": ch,
                        "error": _msg}
            if _st == "continue":
                return {"ok": True, "member": member, "chain": ch,
                        "pending": True, "received": _n,
                        "total": int(_b.get("snapshot_total") or 0) or None}
            snap = _msg
        deltas = _b.get("deltas") or []
        try:
            if snap:
                enc.import_snapshot(snap, expect_chain=ch)
            _raw = [base64.b64decode(d) for d in deltas]
            _applied, _stop = enc.load_deltas(_raw)
        except Exception as e:
            return {"ok": False,
                    "member": member, "chain": ch,
                    "cursor": enc.verified_hash(ch),
                    "error": f"loading the sealed state failed: {type(e).__name__}: {e}"
                             "(rejected; the member state is left exactly as before the load)"}
        _loaded = {"snapshot": bool(snap), "deltas": _applied, "stopped": _stop}
        if _stop:
            return {"ok": False, "member": member, "chain": ch,
                    "cursor": enc.verified_hash(ch),
                    "error": f"WAL is not fully linked: {_stop}"
                             f"({_applied} applied, more feeding required)",
                    "loaded": _loaded}
        return {"ok": True, "member": member, "chain": ch,
                "cursor": enc.verified_hash(ch), "loaded": _loaded}

    def do_sign(self, body):
        try:
            payload = {"block_data": body.get("block_data") or {},
                       "mark": body.get("mark")}
            r = enc.ecall_verify_and_sign(payload)
        except Exception as e:
            return {"ok": False, "error": str(e)}
        out = dict(r)
        out.update({"ok": True, "member": member,
                    "index": members.index(member) + 1})
        return out

    def do_mem(self):
        from urllib.parse import parse_qs, urlparse
        out = {"ok": True, "member": member}

        keys = ("VmSize", "VmRSS", "VmPeak", "VmHWM", "VmData", "VmStk",
                "MemTotal", "MemFree", "MemAvailable")
        for path in ("/proc/self/status", "/proc/meminfo"):
            try:
                kv = {}
                with open(path, encoding="utf-8", errors="replace") as f:
                    for ln in f:
                        if ":" not in ln:
                            continue
                        k, v = ln.split(":", 1)
                        if k.strip() in keys:
                            kv[k.strip()] = v.strip()
                out[path] = kv or "empty"
            except Exception as e:
                out[path] = "ERR %s" % e

        try:
            import resource
            out["rlimit_as"] = list(resource.getrlimit(resource.RLIMIT_AS))
            out["rlimit_data"] = list(resource.getrlimit(resource.RLIMIT_DATA))
        except Exception as e:
            out["rlimit"] = "ERR %s" % e

        try:
            _pg = getattr(enc, "_pages", None) or {}
            out["pages_by_chain"] = {str(c): len(v or {}) for c, v in _pg.items()}
            out["pages_total"] = sum(len(v or {}) for v in _pg.values())
            out["state_root"] = {str(c): enc.state_root(c) for c in _pg}
        except Exception as e:
            out["pages_by_chain"] = "ERR %s" % e

        try:
            import gc
            import sys
            out["py_objects"] = len(gc.get_objects())
            out["py_blocks"] = sys.getallocatedblocks()
        except Exception:
            pass

        q = parse_qs(urlparse(getattr(self, "path", "") or "").query)
        try:
            n = int((q.get("alloc") or ["0"])[0])
        except ValueError:
            n = 0
        if n > 0:
            try:
                buf = bytearray(n * 1024 * 1024)
                buf[0] = 1
                buf[-1] = 1
                out["alloc_probe"] = {"mb": n, "ok": True}
                del buf
            except MemoryError:
                out["alloc_probe"] = {"mb": n, "ok": False, "error": "MemoryError"}
            except Exception as e:
                out["alloc_probe"] = {"mb": n, "ok": False, "error": str(e)[:80]}
        return out

    def do_selftest(self):
        sk = bytes.fromhex(unseal_share(enc.sealed_blob(), enc.measurement))
        msg = b"demo-selftest"
        return {"ok": True, "member": member, "msg": msg.hex(),
                "partial_sig": bls_multisig.sign(sk, msg).hex(),
                "pubkey": expected_pk}

    ROUTES = {
        ("GET", "/"): lambda self: (f"<h3>tee@{member} · Gramine enclave</h3>"
                                    f"<p>measurement={enc.measurement.hex()[:32]}…</p>"
                                    f"<p>identifier={enc.identifier[:32]}…</p>"),
        ("GET", "/health"): do_health,
        ("GET", "/verified"): do_verified,
        ("GET", "/state_snapshot"): do_state_snapshot,
        ("POST", "/load_state"): do_load_state,
        ("POST", "/verify_and_sign"): do_sign,
        ("POST", "/sign"): do_sign,
        ("GET", "/selftest"): do_selftest,
        ("GET", "/mem"): do_mem,
    }

    print(f"[enclave:{member}] running inside the Gramine LibOS; measurement {enc.measurement.hex()[:24]}..."
          f" identifier {enc.identifier[:16]}... key source={src} pubkey {expected_pk[:16]}...", flush=True)
    serve(port, ROUTES, threaded=False,
          timeout=int(os.environ.get("POC_TEE_HTTP_TIMEOUT") or 10),
          deadline=int(os.environ.get("POC_TEE_HTTP_DEADLINE") or 30))


if __name__ == "__main__":
    main()
