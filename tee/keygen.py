#!/usr/bin/env python3

import json
import os
import io
import json
import shutil
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
DEMO_ROOT = os.path.abspath(os.path.join(HERE, ".."))
TEMPLATE = os.path.join(HERE, "enclave_tee.manifest.template")
SCRIPT = os.path.join(HERE, "enclave_tee.py")
SEALED_DIR = os.path.join(HERE, "data", "tee_sealed")
ALL_MEMBERS = ("t1", "t2", "t3", "t4")


def _pydeps_dir() -> str:
    import sysconfig
    return sysconfig.get_paths()["purelib"]


def _render(member: str) -> str:
    if shutil.which("gramine-manifest") is None:
        raise SystemExit("gramine-manifest not found: install gramine first (apt install gramine)")
    manifest = os.path.join(HERE, f"enclave_tee.{member}.manifest")
    cfg_path = (os.environ.get("DEMO_TEE_CFG")
                or os.path.join(DEMO_ROOT, f"config.{member}.json"))
    subprocess.run(["gramine-manifest", "-Dlog_level=error", f"-Dmember={member}",
                    f"-Ddemo_root={DEMO_ROOT}", f"-Dpydeps={_pydeps_dir()}",
                    f"-Dcfg_path={cfg_path}",
                    f"-Dpaged_state={os.environ.get('POC_PAGED_STATE', '0')}",
                    f"-Dpaged_external={os.environ.get('POC_PAGED_EXTERNAL', '0')}",
                    f"-Dpages_src={os.path.join(DEMO_ROOT, 'data', 'pages', member)}",
                    "-Dtee_runtime=gramine-direct",
                    f"-Denclave_size={os.environ.get('DEMO_TEE_ENCLAVE_SIZE', '128M')}",
                    f"-Dmax_threads={os.environ.get('DEMO_TEE_MAX_THREADS', '8')}",
                    f"-Dpal_mem={os.environ.get('DEMO_TEE_PAL_MEM', '64M')}",
                    TEMPLATE, manifest], check=True)
    return manifest


def _atomic_write(path: str, content: str):
    tmp = path + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(content)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)


def _run(member: str, args: list) -> tuple:
    manifest = _render(member)
    base = manifest[:-len(".manifest")] if manifest.endswith(".manifest") else manifest
    proc = subprocess.Popen(
        ["gramine-direct", base, SCRIPT] + args,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, bufsize=1)
    out = {}
    for line in proc.stdout:
        line = line.rstrip("\n")
        if line.startswith("PUBKEY:"):
            parts = line[len("PUBKEY:"):].rsplit(":", 1)
            if len(parts) != 2:
                raise SystemExit(f"[keygen:{member}] malformed PUBKEY protocol line: {line[:80]}")
            _m, pub = parts
            if _m.strip() != member:
                raise SystemExit(
                    f"[keygen:{member}] the enclave reports member name {_m!r} != expected {member!r}"
                    f"(the -Dmember rendering in the manifest is off => the registry would be wrong, refusing to continue)")
            out["pubkey"] = pub.strip()
        elif line.startswith("SEALED:"):
            out["sealed"] = line.split(":", 1)[1].strip()
        elif line.strip():
            print(f"  [enclave:{member}] {line}", flush=True)
    return proc.wait(), out


def _threshold() -> tuple:
    with open(os.path.join(DEMO_ROOT, "config.t1.json"), encoding="utf-8") as f:
        th = json.load(f)["params"]["threshold"]
    return [str(m) for m in th["members"]], int(th["t"])


def _update_configs(pubkeys: dict):
    for name in ["y", "x1", "x2", "x3"] + list(ALL_MEMBERS):
        path = os.path.join(DEMO_ROOT, f"config.{name}.json")
        if not os.path.isfile(path):
            continue
        with open(path, encoding="utf-8") as f:
            cfg = json.load(f)
        y = cfg.setdefault("y", {})
        y["tee_bls_pubkeys"] = dict(sorted(pubkeys.items()))
        for _k in ("bls_group_pubkey", "vss_commitments"):
            y.pop(_k, None)
        with open(path, "w", encoding="utf-8", newline="\n") as f:
            json.dump(cfg, f, ensure_ascii=False, indent=2)
            f.write("\n")
        print(f"  [config] {os.path.basename(path)} <- {len(pubkeys)} member public keys", flush=True)


def _sim_anchor(members, t):
    sys.path.insert(0, os.path.join(DEMO_ROOT, "chain"))
    from tee_sim.keygen import load_or_create

    kf = os.path.join(DEMO_ROOT, "tee", "data", "sim_key.json")
    km = load_or_create(kf, int(t), [str(m) for m in members])
    path = os.path.join(DEMO_ROOT, "config.tee.json")
    with open(path, encoding="utf-8") as f:
        cfg = json.load(f)
    cfg["sim_pubkeys"] = dict(sorted(km["pubkeys"].items()))
    cfg.pop("sim_group_pubkey", None)
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        json.dump(cfg, f, ensure_ascii=False, indent=2)
        f.write("\n")
    print(f"[keygen] sim public-key anchors aligned ({os.path.basename(kf)}): "
          f"{len(km['pubkeys'])} members", flush=True)


def _require_salts():
    def _has_salt(n: str) -> bool:
        if False:
            return True
        cf = os.path.join(DEMO_ROOT, f"config.{n}.json")
        try:
            d = json.load(io.open(cf, encoding="utf-8"))
            return bool(str((d.get("node") or {}).get("salt") or ""))
        except Exception:
            return False

    miss = [n for n in ("y", "x1", "x2", "x3") if not _has_salt(n)]
    if miss:
        raise SystemExit(
            f"[keygen] missing the key salt: {miss}\n"
            f"  the sealed private key binds the enclave measurement, and the measurement contains y authorization public key; without the salt y.pubkey still changes, \n"
            f"  so any blob produced now would fail to unseal at startup.\n"
            f"  correct order: cd {DEMO_ROOT}/chain && python3 init_anchors.py"
            f"  →  python3 tee/keygen.py --force")


def main():
    members, t = _threshold()
    if "--sim" in sys.argv:
        _sim_anchor(members, t)
        return 0
    args = [a for a in sys.argv[1:] if not a.startswith("-")]
    force = "--force" in sys.argv
    if args:
        raise SystemExit(
            "keygen must be run once for the **whole member set** (the registry is written in one go, you cannot add just one):\n"
            f"  usage: python3 keygen.py [--force]     the member set comes from config.t1.json = {members}\n"
            f"        python3 keygen.py --sim       only generate/align the sim keys and public-key anchors")
    if set(members) != set(ALL_MEMBERS):
        raise SystemExit(f"unexpected member set: {members} (this demo fixes it to {list(ALL_MEMBERS)})")

    sealed_ok = all(os.path.isfile(os.path.join(SEALED_DIR, m + ".bin")) for m in members)
    if sealed_ok and not force:
        print(f"[keygen] sealed private keys already exist ({SEALED_DIR}); add --force to regenerate", flush=True)
        return 0

    os.makedirs(SEALED_DIR, exist_ok=True)
    _require_salts()
    print(f"[keygen] multisig keys: {len(members)} members each with an independent private key (quorum t={t})", flush=True)

    pubkeys = {}
    for m in members:
        rc, out = _run(m, ["--genkey"])
        if rc != 0 or "pubkey" not in out or "sealed" not in out:
            raise SystemExit(f"[keygen:{m}] generation failed: rc={rc} (missing public key/blob)")
        pubkeys[m] = out["pubkey"]
        _atomic_write(os.path.join(SEALED_DIR, m + ".pub"), out["pubkey"])
        _atomic_write(os.path.join(SEALED_DIR, m + ".bin"), out["sealed"])
        print(f"[keygen:{m}] public key {out['pubkey'][:24]}...  blob {len(out['sealed']) // 2}B written",
              flush=True)

    _update_configs(pubkeys)
    print(f"[keygen] done: {len(pubkeys)} member public keys registered, quorum={t}/{len(members)}",
          flush=True)
    print("[keygen] keys changed: clear data/ before starting, otherwise historical block signatures will not verify", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
