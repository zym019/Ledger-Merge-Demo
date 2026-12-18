from __future__ import annotations

import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, HERE)

import keyfile as KF
import config as C
from model import fq_to_hex, blake3_hash, slot_hex
from secp256k1 import privkey_to_pubkey

NODES = ("y", "x1", "x2", "x3")


def _p(name: str) -> str:
    return os.path.join(ROOT, name)


def _load(name: str) -> dict:
    with open(_p(name), encoding="utf-8") as f:
        return json.load(f)


def _dump(name: str, obj: dict) -> None:
    with open(_p(name), "w", encoding="utf-8") as f:
        json.dump(obj, f, ensure_ascii=False, indent=2)
        f.write("\n")


def _ensure_salt(name: str) -> None:
    import secrets
    path = f"config.{name}.json"
    d = _load(path)
    node = d.setdefault("node", {})
    if str(node.get("salt") or ""):
        return
    node["salt"] = secrets.token_hex(32)
    _dump(path, d)
    print(f"[init] generated node.salt for {name} "
          f"({node['salt'][:8]}... ; this is a NEW identity)")



def main() -> None:
    for n in NODES:
        _ensure_salt(n)
    salts = {}
    for n in NODES:
        salts[n] = KF.load_or_create(os.path.join(ROOT, "data", n), n,
                                     with_bal=(n != "y"),
                                     cfg=_load(f"config.{n}.json"))

    gen = {}
    for n in ("x1", "x2", "x3"):
        salt = slot_hex(salts[n]["bal_salt"])
        gen[n] = fq_to_hex(blake3_hash([int(0), salt]))
    y_pub = privkey_to_pubkey(KF.derive_node_priv(
        salts["y"]["node_salt"], "y", C.N_ORDER)).hex()

    tee = _load("config.tee.json")
    kf_rel = tee.get("sim_keyfile") or "tee/data/sim_key.json"
    sim_key_path = kf_rel if os.path.isabs(kf_rel) else _p(kf_rel)
    want_sim = (os.environ.get("DEMO_TEE_BACKEND", "").lower() == "sim"
                or os.path.exists(sim_key_path))
    sim_pubs = None
    if want_sim:
        from tee_sim.keygen import load_or_create as sim_load
        th = tee.get("threshold") or {}
        km = sim_load(sim_key_path, int(th["t"]), [str(m) for m in tee["members"]])
        sim_pubs = dict(sorted(km["pubkeys"].items()))

    for n in ("x1", "x2", "x3"):
        d = _load(f"config.{n}.json")
        d.setdefault("y", {})["pubkey"] = y_pub
        d["genesis_bal_commit"] = gen[n]
        _dump(f"config.{n}.json", d)
    d = _load("config.y.json")
    d.setdefault("y", {})["pubkey"] = y_pub
    d["genesis_bal_commit"] = dict(gen)
    _dump("config.y.json", d)
    for m in ("t1", "t2", "t3", "t4"):
        f = f"config.{m}.json"
        if not os.path.isfile(_p(f)):
            continue
        d = _load(f)
        d.setdefault("y", {})["pubkey"] = y_pub
        _dump(f, d)
    if sim_pubs:
        tee["sim_pubkeys"] = sim_pubs
        tee.pop("sim_group_pubkey", None)
        _dump("config.tee.json", tee)

    print("[init] y.addr                =", y_pub)
    for n in ("x1", "x2", "x3"):
        print(f"[init] genesis_bal_commit[{n}] =", gen[n])
    if sim_pubs:
        print("[init] sim_pubkeys             =", ", ".join(
            f"{m}={p[:12]}…" for m, p in sim_pubs.items()))
    print("[init] aligned 5 configs (y/x1/x2/x3/tee)")


if __name__ == "__main__":
    main()
