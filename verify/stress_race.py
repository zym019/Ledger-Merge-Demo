#!/usr/bin/env python3
import json
import os
import sys
import threading
import time
import urllib.error
import urllib.request

GO = os.environ.get("GO_URL", "http://127.0.0.1:8401")
_DEMO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LOG = os.environ.get("XLOG", os.path.join(_DEMO_ROOT, "logs", "x1.log"))
READS = ["/state", "/utxos", "/headers", "/accounts", "/healthz", "/identity"]
N_READ = int(os.environ.get("N_READ", "8"))
N_ITER = int(os.environ.get("N_ITER", "25"))
N_TX = int(os.environ.get("N_TX", "5"))

errors = []
stop = threading.Event()


def get(path, timeout=10):
    try:
        with urllib.request.urlopen(GO + path, timeout=timeout) as r:
            r.read(64)
            return r.status
    except Exception as e:
        return f"{type(e).__name__}"


def post(path, body, timeout=30):
    req = urllib.request.Request(GO + path, data=json.dumps(body).encode(),
                                 headers={"Content-Type": "application/json"},
                                 method="POST")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as e:
        try:
            return e.code, json.loads(e.read() or b"{}")
        except Exception:
            return e.code, {}
    except Exception as e:
        return 0, {"error": f"{type(e).__name__}: {e}"}


def reader(i):
    n = 0
    while not stop.is_set() and n < N_ITER:
        p = READS[n % len(READS)]
        st = get(p)
        if st != 200:
            errors.append(f"reader{i} {p} -> {st}")
        n += 1


def log_lines():
    try:
        with open(LOG, encoding="utf-8", errors="replace") as f:
            return f.read().splitlines()
    except Exception:
        return []


def main():
    t0 = time.time()
    n0 = len(log_lines())
    ths = [threading.Thread(target=reader, args=(i,), daemon=True) for i in range(N_READ)]
    for t in ths:
        t.start()
    sent = []
    for k in range(N_TX):
        st, body = post("/transfer", {"from": "alice", "addr": "bob", "amount": 1,
                                      "remark": f"stress{k}"})
        sent.append((st, body.get("code")))
        time.sleep(0.2)
    for t in ths:
        t.join(timeout=60)
    stop.set()
    time.sleep(1.0)
    st = get("/healthz", timeout=5)
    alive = st == 200

    bad_log = ""
    fresh = "\n".join(log_lines()[n0:])
    for pat in ("concurrent map read and map write", "fatal error", "panic:"):
        if pat in fresh:
            bad_log = pat

    print(f"readers {N_READ}×{N_ITER}, writes {N_TX}, elapsed {time.time()-t0:.1f}s")
    print("transfer results:", sent)
    print("final /healthz:", st, "→", "alive" if alive else "**DEAD**")
    print("fatal log line:", bad_log or "none")
    if errors:
        print(f"read failures: {len(errors)}, first 5:", errors[:5])
    ok = alive and not bad_log and not errors
    print("verdict:", "✅ concurrency-safe" if ok else "✗ still failing")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
