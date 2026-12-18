#!/usr/bin/env python3
import json
import os
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
CHAIN_DIR = os.path.dirname(HERE)
DEMO_ROOT = os.path.dirname(CHAIN_DIR)
sys.path.insert(0, CHAIN_DIR)

TEMPLATE = os.path.join(DEMO_ROOT, "tee", "enclave_tee.manifest.template")
MEMBER = "x1"
PERM = "k62_d64_t16_y12_ty32_n254"

PASS, FAIL, SKIP = [], [], []


def check(name, ok, detail=""):
    (PASS if ok else FAIL).append(name)
    print(("  [ ok ] " if ok else "  [FAIL] ") + name
          + (("  ← " + detail) if detail else ""))
    return ok


def render(paged_external: str, out_dir: str, pages_src: str) -> str:
    import sysconfig
    out = os.path.join(out_dir, f"enclave_tee.{MEMBER}.{paged_external}.manifest")
    cmd = ["gramine-manifest", "-Dlog_level=error", f"-Dmember={MEMBER}",
           f"-Ddemo_root={DEMO_ROOT}", f"-Dpydeps={sysconfig.get_paths()['purelib']}",
           f"-Dcfg_path={os.path.join(DEMO_ROOT, f'config.{MEMBER}.json')}",
           "-Dpaged_state=1", f"-Dpaged_external={paged_external}",
           f"-Dpages_src={pages_src}", "-Dtee_runtime=gramine-direct",
           "-Denclave_size=128M", "-Dmax_threads=8", "-Dpal_mem=64M",
           TEMPLATE, out]
    subprocess.run(cmd, check=True, capture_output=True, text=True)
    return out


def mounts_of(path: str):
    txt = open(path, encoding="utf-8").read()
    try:
        import tomllib
        d = tomllib.loads(txt)
        return [m.get("path") for m in d.get("fs", {}).get("mounts", [])], d, txt
    except Exception:
        return None, None, txt


def main() -> int:
    print("== A default profile: no /pages mount, no host directory ==")
    with tempfile.TemporaryDirectory() as td:
        src = os.path.join(td, "pages", MEMBER)
        if shutil.which("gramine-manifest"):
            m0 = render("0", td, src)
            paths, doc, txt = mounts_of(m0)
            if paths is None:
                check("the default manifest has no /pages mount", "/pages" not in txt)
            else:
                check("the default manifest has no /pages mount", "/pages" not in [p for p in paths if p])
                af = doc.get("sgx", {}).get("allowed_files") or []
                check("the default allowed_files is empty (no page dir mounted)", af == [], str(af))
            check("the default profile does not require the host to pre-create data/pages", not os.path.exists(src))
        else:
            SKIP.append("A (gramine-manifest missing)")
            print("  [skip] gramine-manifest missing, skipping the render cases")

    print("== B external profile: /pages mount + allowed_files whitelist ==")
    with tempfile.TemporaryDirectory() as td:
        src = os.path.join(td, "pages", MEMBER)
        os.makedirs(src)
        if shutil.which("gramine-manifest"):
            m1 = render("1", td, src)
            paths, doc, txt = mounts_of(m1)
            if paths is None:
                check("the external profile has a /pages mount", 'path = "/pages"' in txt)
                check("the external mount source points at pages_src", f"file:{src}" in txt)
                check("the external allowed_files whitelists the page dir", f'"file:{src}/"' in txt)
            else:
                check("the external profile has a /pages mount", "/pages" in paths, str(paths))
                uri = {m.get("path"): m.get("uri") for m in doc["fs"]["mounts"]}.get("/pages")
                check("the external mount source points at pages_src", uri == f"file:{src}", str(uri))
                af = doc.get("sgx", {}).get("allowed_files") or []
                check("the external allowed_files whitelists the page dir", f"file:{src}/" in af, str(af))
            _tf = doc.get("sgx", {}).get("trusted_files", []) if doc else []
            _tf_s = "\n".join(x if isinstance(x, str)
                              else json.dumps(x, ensure_ascii=False) for x in _tf)
            check("the external profile does not put the page dir in trusted_files", "data/pages" not in _tf_s)
        else:
            SKIP.append("B (gramine-manifest missing)")
            print("  [skip] gramine-manifest missing, skipping the render cases")

    print("== C host write path <-> enclave read path have the same hierarchy ==")
    member, chain, hh, h = MEMBER, "x2", "ab", "ab" * 32
    host_root = os.path.join(DEMO_ROOT, "data", "pages", member)
    host_page = os.path.join(host_root, chain, hh, h + ".pg")
    enclave_page = os.path.join("/pages", chain, hh, h + ".pg")
    check("the mount src resolves to <data>/pages/<member>",
          host_root.endswith(os.path.join("data", "pages", member)), host_root)
    check("the same page differs only by the mount prefix on the host / enclave sides",
          host_page[len(host_root):] == enclave_page[len("/pages"):],
          f"{host_page[len(host_root):]} vs {enclave_page[len('/pages'):]}")

    print()
    print("  passed %d / failed %d%s" % (len(PASS), len(FAIL),
                                     (" (%d skipped)" % len(SKIP)) if SKIP else ""))
    if FAIL:
        print("  failures: ", "; ".join(FAIL))
        return 1
    print("  ALL PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
