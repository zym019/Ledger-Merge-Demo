#!/usr/bin/env python3
import argparse
import concurrent.futures
import json
import os
import shutil
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
DEMO = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(DEMO, "chain"))
from zkcore import zk_binius as ZB
from zkcore import zk_export as ZE

ZK = os.environ.get("ZK_EXE") or ZE.hash_bin_path()

DEFAULT_CHUNK = 64

BEGIN = "===BEGIN-ZK-PROOF==="
END = "===END-ZK-PROOF==="


def run(cmd, **kw):
    return subprocess.run(cmd, capture_output=True, text=True, **kw)


def zk(*args, **kw):
    return run([ZK] + list(args), **kw)


AND_TABLE = {"k62_d64_t16_y12_ty32_n254": (0, 162493)}


def params_sig(params):
    return "k%d_d%d_t%d_y%d_ty%d_n%d" % (
        params["kdepth"], params["depth"], params["txdepth"],
        params["ydepth"], params["tree_y"], params["n_src"])


def _and_counts_cli(params_steps, timeout=120):
    r = zk("stats-chip", "--steps", str(max(1, params_steps)), timeout=timeout)
    try:
        d = json.loads(r.stdout)
        return int(d["n_and_main"]), int(d["n_and_chip"])
    except Exception:
        raise SystemExit("stats-chip parse failed: %s" % (r.stdout or r.stderr)[:300])


def and_counts(sig, params_steps, timeout=120):
    v = AND_TABLE.get(sig)
    if v is None:
        return _and_counts_cli(params_steps, timeout)
    if os.environ.get("POC_ZK_CHECK_AND") == "1":
        got = _and_counts_cli(params_steps, timeout)
        if got != v:
            raise SystemExit("and count does not match the constant table (sig=%s): table %s, measured %s -- "
                             "parameters or hash variant changed, please update AND_TABLE" % (sig, v, got))
        return got
    return v


def ensure_states(payload, workdir):
    if payload.get("states") and len(payload["states"]) == len(payload["steps"]):
        return payload["states"], "payload"
    pp = os.path.join(workdir, "payload_for_states.json")
    json.dump(payload, open(pp, "w"))
    sp = os.path.join(workdir, "states.json")
    r = zk("replay", "--payload", pp, "--out", sp)
    if not os.path.exists(sp):
        raise SystemExit("cannot obtain states (not in the payload and replay also failed): %s" % (r.stdout or r.stderr)[:300])
    d = json.load(open(sp))
    if d.get("zn_ok") is False:
        raise SystemExit("payload zn does not match the final state of the state chain (wrong zn): %s" % sp)
    return d["states"], "replay"


def split(payload, states, pieces, workdir):
    n = len(payload["steps"])
    pieces = max(1, min(pieces, n))
    bounds = [round(i * n / pieces) for i in range(pieces + 1)]
    subs = []
    for i in range(pieces):
        a, b = bounds[i], bounds[i + 1]
        if a == b:
            continue
        sub = {
            "circuit_id": payload["circuit_id"],
            "n_steps": b - a,
            "params": payload["params"],
            "z0": payload["z0"] if a == 0 else states[a - 1],
            "zn": payload["zn"] if b == n else states[b - 1],
            "steps": payload["steps"][a:b],
            "hash": payload.get("hash", "blake3"),
        }
        f = os.path.join(workdir, "part_%02d.json" % i)
        json.dump(sub, open(f, "w"))
        subs.append({"i": i, "a": a, "b": b, "path": f,
                     "out": os.path.join(workdir, "proof_%02d.json" % i)})
    return subs


def prove_local(subs, chunk, par):
    def one(s):
        r = run([ZK, "prove", "--payload", s["path"], "--out", s["out"], "--chip",
                 "--chunk", str(chunk)])
        if not os.path.exists(s["out"]):
            return "shard %d proof failed: %s" % (s["i"], (r.stdout or r.stderr)[-200:])
        return None
    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, par)) as ex:
        errs = [e for e in ex.map(one, subs) if e]
    if errs:
        raise SystemExit("\n".join(errs))


def prove_remote(subs, hosts, chunk, workdir, transport="auto"):
    if len(hosts) < len(subs):
        raise SystemExit("hosts(%d) fewer than shards(%d): one machine per shard" % (len(hosts), len(subs)))
    base = (os.environ.get("ZK_SSH_OPTS") or "").split()

    def extract(out):
        i = out.find(BEGIN.encode())
        if i < 0:
            return None
        i += len(BEGIN)
        j = out.find(END.encode(), i)
        return out[i:j] if j > 0 else None

    def via_pipe(s, h):
        part = open(s["path"], "rb").read()
        r = subprocess.run(["ssh"] + base + ["-T", h, "%s prove --payload - --out - --chip --chunk %d"
                                             % (ZK, chunk)],
                           input=part, capture_output=True)
        body = extract(r.stdout)
        if body is None:
            return "shard %d: %s did not return the proof with the marker (%s)" % (
                s["i"], h, (r.stderr or r.stdout)[-200:])
        open(s["out"], "wb").write(body)
        return None

    def via_scp(s, h):
        rd = "/tmp/distprove_%d_%d" % (os.getpid(), s["i"])
        try:
            run(["ssh"] + base + [h, "mkdir -p %s" % rd])
            if run(["scp", "-q"] + base + [s["path"], "%s:%s/part.json" % (h, rd)]).returncode != 0:
                return "shard %d: upload to %s failed" % (s["i"], h)
            cmd = "cd %s && %s prove --payload part.json --out proof.json --chip --chunk %d" % (
                rd, ZK, chunk)
            r = run(["ssh"] + base + [h, cmd])
            if run(["scp", "-q"] + base + ["%s:%s/proof.json" % (h, rd), s["out"]]).returncode != 0:
                return "shard %d: fetch back from %s failed  prove=%s" % (
                    s["i"], h, (r.stdout or r.stderr)[-160:])
            return None
        finally:
            run(["ssh"] + base + [h, "rm -rf %s" % rd])

    def one(kv):
        s, h = kv
        if transport != "scp":
            e = via_pipe(s, h)
            if e is None:
                return None
            if transport == "pipe":
                return e
            e2 = via_scp(s, h)
            return None if e2 is None else "%s\n  -> falling back to scp also failed: %s" % (e, e2)
        return via_scp(s, h)

    with concurrent.futures.ThreadPoolExecutor(max_workers=len(subs)) as ex:
        errs = [e for e in ex.map(one, zip(subs, hosts)) if e]
    if errs:
        raise SystemExit("\n".join(errs))


def merge(payload, subs, workdir):
    n = len(payload["steps"])
    chunks = []
    backend = n_chips = None
    for s in subs:
        d = json.load(open(s["out"]))
        if not d.get("ok"):
            raise SystemExit("proof of shard %d is not ok: %s" % (s["i"], str(d.get("msg"))[:200]))
        backend = backend or d.get("backend")
        n_chips = n_chips or d.get("n_chips")
        if d.get("chunks"):
            chunks.extend(d["chunks"])
        else:
            chunks.append({
                "proof_b64": d["proof_b64"],
                "z0": json.load(open(s["path"]))["z0"],
                "zn": d["zn"],
                "num_steps": d["num_steps"],
                "n_chips": d["n_chips"],
                "circuit_digest": d["circuit_digest"],
                "vk_digest": d["vk_digest"],
            })
    if sum(c["num_steps"] for c in chunks) != n:
        raise SystemExit("shard steps total %d != block steps %d" % (sum(c["num_steps"] for c in chunks), n))
    ma, ca = and_counts(params_sig(payload["params"]), n)
    merged = {
        "ok": True, "mode": "chip-chunked" if len(chunks) > 1 else "chip",
        "backend": backend, "circuit_id": payload["circuit_id"], "n_chips": n_chips,
        "circuit_digest": ZB.circuit_digest(payload["circuit_id"], n),
        "vk_digest": ZB.vk_digest_chip(payload["circuit_id"], n, ma, ca),
        "num_steps": n, "chunks": chunks if len(chunks) > 1 else [],
        "proof_b64": chunks[0]["proof_b64"] if len(chunks) == 1 else "",
        "vk_b64": "", "zn": payload["zn"],
        "msg": "dist_prove: merging %d shards (client side)" % len(chunks),
    }
    if len(chunks) == 1:
        merged["circuit_digest"] = chunks[0]["circuit_digest"]
        merged["vk_digest"] = chunks[0]["vk_digest"]
    out = os.path.join(workdir, "merged_proof.json")
    json.dump(merged, open(out, "w"))
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--payload", required=True)
    ap.add_argument("--pieces", type=int, default=0, help="how many shards (default %d steps/shard)" % DEFAULT_CHUNK)
    ap.add_argument("--chunk", type=int, default=DEFAULT_CHUNK, help="max steps per shard")
    ap.add_argument("--hosts", default="", help="comma separated; empty = local multi-process")
    ap.add_argument("--par", type=int, default=0, help="local concurrent processes (default = shard count)")
    ap.add_argument("--transport", default="auto", choices=["auto", "pipe", "scp"],
                    help="cross-machine transport: auto=pipe first, fall back to scp / pipe=pipe only / scp=write to disk and back")
    ap.add_argument("--workdir", default="")
    ap.add_argument("--keep", action="store_true", help="keep intermediate files")
    ap.add_argument("--verify", action="store_true",
                    help="verify again locally after merging (off by default: y verifies anyway, a local check costs ~1.8s)")
    ap.add_argument("--no-verify", action="store_true", help="(kept for compatibility, already the default)")
    args = ap.parse_args()

    payload = json.load(open(args.payload))
    n = len(payload["steps"])
    wd = args.workdir or os.path.join("/tmp", "distprove_%d" % os.getpid())
    os.makedirs(wd, exist_ok=True)

    pieces = args.pieces or max(1, -(-n // args.chunk))
    states, src = ensure_states(payload, wd)
    print("[dist] block %d steps -> %d shards (states source: %s)" % (n, pieces, src))

    subs = split(payload, states, pieces, wd)
    print("[dist] split: " + ", ".join("%d..%d" % (s["a"], s["b"]) for s in subs))

    hosts = [h.strip() for h in args.hosts.split(",") if h.strip()]
    if hosts:
        print("[dist] dispatch to %d machines (transport: %s)" % (len(hosts), args.transport))
        prove_remote(subs, hosts, args.chunk, wd, args.transport)
    else:
        par = args.par or len(subs)
        print("[dist] local parallelism: %d processes x <= %d steps per shard" % (par, args.chunk))
        prove_local(subs, args.chunk, par)

    merged = merge(payload, subs, wd)
    print("[dist] merge -> %s" % merged)

    if args.verify and not args.no_verify:
        r = zk("verify", "--proof", merged, "--payload", args.payload)
        try:
            d = json.loads(r.stdout)
            ok = bool(d.get("ok"))
            print("[dist] verify: %s" % ("OK" if ok else "FAIL " + str(d.get("msg"))[:200]))
        except Exception:
            ok = False
            print("[dist] verify output is unexpected: %s" % (r.stdout or r.stderr)[:300])
        if not ok:
            return 1

    if not args.keep and not args.workdir:
        shutil.rmtree(wd, ignore_errors=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
