
import json
import os
import shutil
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
DEMO_ROOT = os.path.abspath(os.path.join(HERE, ".."))
TEMPLATE = os.path.join(HERE, "enclave_tee.manifest.template")

MEMBER = os.environ.get("DEMO_TEE_MEMBER") or (sys.argv[1] if len(sys.argv) > 1 else None)
if MEMBER not in ("t1", "t2", "t3", "t4"):
    raise SystemExit("usage: python tee_server.py <t1|t2|t3|t4> (or set DEMO_TEE_MEMBER)")

RESTART_BUDGET = int(os.environ.get("TEE_RESTART_BUDGET", "10"))


def _port() -> int:
    env = os.environ.get("DEMO_TEE_PORT")
    if env:
        return int(env)
    cfg_path = (os.environ.get("DEMO_CONFIG")
                or os.path.join(DEMO_ROOT, f"config.{MEMBER}.json"))
    try:
        with open(cfg_path, encoding="utf-8") as f:
            cfg = json.load(f)
        _p = (cfg.get("node") or {}).get("tee_port")
        if _p:
            return int(_p)
        url = cfg.get("services", {}).get("tee", {}).get(MEMBER, "")
        if url:
            return int(url.rsplit(":", 1)[1].rstrip("/"))
    except Exception:
        pass
    return {"t1": 9401, "t2": 9402, "t3": 9403, "t4": 9404}[MEMBER]


def _pydeps_dir() -> str:
    import sysconfig
    return sysconfig.get_paths()["purelib"]


def _hash_variant() -> str:
    """Hash variant the enclave must use (blake3/sha256/sha3/sha3-384/sha3-512).

    The enclave is a separate process group: Gramine only forwards loader.env
    entries, so POC_HASH must be baked into the manifest, otherwise
    chain/zkcore/hashing.py falls back to blake3 (32-byte) inside the enclave
    and every 384/512-bit block is refused.
    """
    v = (os.environ.get("POC_HASH") or os.environ.get("ZK_HASH_VARIANT") or "").strip().lower()
    if not v:
        try:
            with open(os.path.join(DEMO_ROOT, "config.zkp.json"), encoding="utf-8") as f:
                v = str(json.load(f).get("hash") or "").strip().lower()
        except Exception:
            v = ""
    valid = ("blake3", "sha256", "sha3", "sha3-384", "sha3-512")
    if v not in valid:
        raise SystemExit(f"[tee:{MEMBER}] unsupported hash variant {v!r}; expected one of {valid}")
    return v


def render_manifest() -> str:
    if shutil.which("gramine-manifest") is None:
        raise SystemExit("gramine-manifest not found: install gramine first (apt install gramine)")
    manifest = os.path.join(HERE, f"enclave_tee.{MEMBER}.manifest")
    _cfg_path = (os.environ.get("DEMO_TEE_CFG")
                 or os.path.join(DEMO_ROOT, f"config.{MEMBER}.json"))
    _paged_ext = os.environ.get("POC_PAGED_EXTERNAL", "0")
    _pages_src = os.path.join(DEMO_ROOT, "data", "pages", MEMBER)
    if _paged_ext == "1":
        os.makedirs(_pages_src, exist_ok=True)
    else:
        try:
            _stale = os.path.isdir(_pages_src) and any(True for _ in os.scandir(_pages_src))
        except OSError:
            _stale = False
        if _stale:
            print(f"[tee:{MEMBER}] WARN found leftover external page store {_pages_src} (POC_PAGED_EXTERNAL=0 now, "
                  f"this mode does not read it) -- consider bash run.sh reset to clean it up", flush=True)
    cmd = ["gramine-manifest", "-Dlog_level=error", f"-Dmember={MEMBER}",
           f"-Ddemo_root={DEMO_ROOT}", f"-Dpydeps={_pydeps_dir()}",
           f"-Dcfg_path={_cfg_path}",
           f"-Dpaged_state={os.environ.get('POC_PAGED_STATE', '0')}",
           f"-Dpaged_external={_paged_ext}",
           f"-Dpages_src={_pages_src}",
           f"-Dtee_runtime=gramine-direct",
           f"-Dtee_profile={os.environ.get('POC_TEE_PROFILE', '0')}",
           f"-Denclave_size={os.environ.get('DEMO_TEE_ENCLAVE_SIZE', '128M')}",
           f"-Dmax_threads={os.environ.get('DEMO_TEE_MAX_THREADS', '8')}",
           f"-Dpal_mem={os.environ.get('DEMO_TEE_PAL_MEM', '64M')}",
           f"-Dhash_variant={_hash_variant()}",
           TEMPLATE, manifest]
    print(f"[tee:{MEMBER}] rendering manifest: {' '.join(cmd)}", flush=True)
    subprocess.run(cmd, check=True)
    return manifest


def main():
    port = _port()
    manifest = render_manifest()
    sealed_dir = os.path.join(HERE, "data", "tee_sealed")
    os.makedirs(sealed_dir, exist_ok=True)
    sealed_path = os.path.join(sealed_dir, f"{MEMBER}.bin")
    base = manifest[:-len(".manifest")] if manifest.endswith(".manifest") else manifest
    script = os.path.join(HERE, "enclave_tee.py")

    def read_sealed_hex():
        try:
            with open(sealed_path, encoding="utf-8") as f:
                return f.read().strip()
        except OSError:
            return None

    if not read_sealed_hex():
        raise SystemExit(
            f"[tee:{MEMBER}] the sealed private-key blob is missing {sealed_path} => run keygen once first:\n"
            f"    python3 {os.path.join(os.path.dirname(HERE), 'tee', 'keygen.py')}"
            f"   (all members at once; run.sh start does not run keygen automatically)")
    failures = 0
    while True:
        sealed_hex = read_sealed_hex()
        cmd = ["gramine-direct", base, script, str(port)]
        if sealed_hex:
            cmd.append(sealed_hex)
        print(f"[tee:{MEMBER}] starting the Gramine enclave (sealed={'yes' if sealed_hex else 'no'}):"
              f"gramine-direct enclave_tee.{MEMBER} {script} {port}"
              f"{' <sealed>' if sealed_hex else ''}", flush=True)
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT, text=True, bufsize=1)
        exported = False
        for line in proc.stdout:
            line = line.rstrip("\n")
            if line.startswith("SEALED:") and not exported:
                hexs = line[len("SEALED:"):].strip()
                blob = bytes.fromhex(hexs)
                tmp = sealed_path + ".tmp"
                _fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
                with os.fdopen(_fd, "w", encoding="utf-8") as f:
                    f.write(hexs)
                    f.flush()
                    os.fsync(f.fileno())
                os.replace(tmp, sealed_path)
                exported = True
                print(f"[tee:{MEMBER}] the host saved the sealed shard blob {sealed_path}"
                      f"({len(blob)}B; simulated sealing => the host can unseal it, see docs/TEE.md)",
                      flush=True)
                continue
            print(f"[enclave:{MEMBER}] {line}", flush=True)
        rc = proc.wait()
        failures += 1
        if failures >= RESTART_BUDGET:
            print(f"[tee:{MEMBER}] the enclave failed/exited {failures} times in a row, "
                  f"giving up (see the log above)", flush=True)
            return rc or 1
        print(f"[tee:{MEMBER}] enclave exited rc={rc}"
              f"{' (the serve loop should not exit on its own)' if rc == 0 else ''}"
              f", restarting in 1s ({failures}/{RESTART_BUDGET})", flush=True)
        time.sleep(1)


if __name__ == "__main__":
    sys.exit(main())
